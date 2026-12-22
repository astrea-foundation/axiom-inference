//! Bounded, memory-only admission. A ticket owns capacity until engine cleanup.
use axiom_pool_protocol::types::Operation;
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{Arc, Mutex},
};
use tokio::sync::Notify;

pub const MAX_WAITING: usize = 12;
pub const MAX_ACCOUNT_JOBS: usize = 9;
pub const MAX_QUEUE_SECONDS: u64 = 30;

struct Entry {
    id: u64,
    tokens: u32,
    operation: Operation,
}
struct State {
    next: u64,
    running: u32,
    tokens: u32,
    image: bool,
    video: bool,
    closed_lanes: Vec<Operation>,
    waiting: VecDeque<Entry>,
    accounts: BTreeMap<String, usize>,
}
pub struct Capacity {
    sequences: u32,
    budget: u32,
    state: Mutex<State>,
    pub changed: Notify,
}
pub struct Ticket {
    owner: Arc<Capacity>,
    id: u64,
    account: String,
    tokens: u32,
    operation: Operation,
    running: bool,
}
impl Capacity {
    pub fn new(sequences: u32, budget: u32) -> Arc<Self> {
        Arc::new(Self {
            sequences,
            budget,
            state: Mutex::new(State {
                next: 0,
                running: 0,
                tokens: 0,
                image: false,
                video: false,
                closed_lanes: Vec::new(),
                waiting: VecDeque::new(),
                accounts: BTreeMap::new(),
            }),
            changed: Notify::new(),
        })
    }
    /// An unknown engine outcome cannot release that lane back to a second job.
    pub fn close_lane(&self, operation: Operation) {
        let mut s = self.state.lock().unwrap();
        if !s.closed_lanes.contains(&operation) {
            s.closed_lanes.push(operation);
        }
        drop(s);
        self.changed.notify_waiters();
    }
    /// Lanes that take no more work until the next boot.
    pub fn closed_lanes(&self) -> Vec<Operation> {
        self.state.lock().unwrap().closed_lanes.clone()
    }
    pub fn enter(
        self: &Arc<Self>,
        account: &str,
        tokens: u32,
        operation: Operation,
    ) -> Option<Ticket> {
        let mut s = self.state.lock().unwrap();
        if s.closed_lanes.contains(&operation)
            || tokens == 0
            || tokens > self.budget
            || s.waiting.len() >= MAX_WAITING
            || s.accounts.get(account).copied().unwrap_or(0) >= MAX_ACCOUNT_JOBS
        {
            return None;
        }
        s.next += 1;
        let id = s.next;
        s.waiting.push_back(Entry {
            id,
            tokens,
            operation,
        });
        *s.accounts.entry(account.into()).or_default() += 1;
        drop(s);
        self.changed.notify_waiters();
        Some(Ticket {
            owner: self.clone(),
            id,
            account: account.into(),
            tokens,
            operation,
            running: false,
        })
    }
}
impl Ticket {
    pub fn try_start(&mut self) -> bool {
        if self.running {
            return true;
        }
        let mut s = self.owner.state.lock().unwrap();
        // Oldest request that fits wins. An image waiting for the image lane
        // cannot block chat, and no request holds a partial token reservation.
        let eligible = s.waiting.iter().position(|e| {
            !s.closed_lanes.contains(&e.operation)
                && s.running < self.owner.sequences
                && e.tokens <= self.owner.budget - s.tokens
                && (e.operation != Operation::Image || !s.image)
                && (e.operation != Operation::Video || !s.video)
        });
        if eligible.is_none_or(|i| s.waiting[i].id != self.id) {
            return false;
        }
        s.waiting.remove(eligible.unwrap());
        s.running += 1;
        s.tokens += self.tokens;
        s.image |= self.operation == Operation::Image;
        s.video |= self.operation == Operation::Video;
        self.running = true;
        drop(s);
        self.owner.changed.notify_waiters();
        true
    }
    pub fn owner(&self) -> Arc<Capacity> {
        self.owner.clone()
    }
}
impl Drop for Ticket {
    fn drop(&mut self) {
        let mut s = self.owner.state.lock().unwrap();
        if self.running {
            s.running -= 1;
            s.tokens -= self.tokens;
            if self.operation == Operation::Video {
                s.video = false;
            }
            if self.operation == Operation::Image {
                s.image = false;
            }
        } else {
            s.waiting.retain(|e| e.id != self.id);
        }
        let count = s.accounts.get_mut(&self.account).unwrap();
        *count -= 1;
        if *count == 0 {
            s.accounts.remove(&self.account);
        }
        drop(s);
        self.owner.changed.notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tokens_slots_and_account_quota_are_owned_and_released_together() {
        let c = Capacity::new(4, 65536);
        let mut a = c.enter("a", 32768, Operation::Chat).unwrap();
        assert!(a.try_start());
        let mut b = c.enter("a", 32768, Operation::Chat).unwrap();
        assert!(b.try_start());
        let mut d = c.enter("b", 1, Operation::Chat).unwrap();
        assert!(!d.try_start());
        drop(a);
        assert!(d.try_start());
        drop(b);
        drop(d);
        let mut full = c.enter("a", 65536, Operation::Chat).unwrap();
        assert!(full.try_start());
    }

    #[test]
    fn max_tier_account_concurrency_permits_nine_jobs_and_rejects_tenth() {
        let c = Capacity::new(4, 65536);
        let mut held = Vec::new();
        for idx in 0..MAX_ACCOUNT_JOBS {
            let mut ticket = c.enter("max-acct", 1, Operation::Chat).unwrap();
            if idx < 4 {
                assert!(ticket.try_start());
            }
            held.push(ticket);
        }
        assert!(c.enter("max-acct", 1, Operation::Chat).is_none());
        held.pop();
        let next = c.enter("max-acct", 1, Operation::Chat).unwrap();
        drop(next);
    }
    #[test]
    fn short_chats_use_all_four_sequences_without_overcommitting_long_contexts() {
        let c = Capacity::new(4, 65536);
        let mut jobs = Vec::new();
        for i in 0..4 {
            let mut j = c.enter(&i.to_string(), 8192, Operation::Chat).unwrap();
            assert!(j.try_start());
            jobs.push(j);
        }
        let mut waiting = c.enter("next", 8192, Operation::Chat).unwrap();
        assert!(!waiting.try_start());
        jobs.pop();
        assert!(waiting.try_start());
    }
    #[test]
    fn queue_is_bounded_and_dropped_waiters_do_not_block_successors() {
        let c = Capacity::new(1, 10);
        let mut running = c.enter("active", 10, Operation::Chat).unwrap();
        assert!(running.try_start());
        let mut waiting = (0..MAX_WAITING)
            .map(|i| c.enter(&i.to_string(), 10, Operation::Chat).unwrap())
            .collect::<Vec<_>>();
        assert!(c.enter("overflow", 10, Operation::Chat).is_none());
        waiting.remove(0);
        drop(running);
        assert!(waiting[0].try_start());
    }
    #[test]
    fn queued_images_cannot_block_chat_or_run_two_images() {
        let c = Capacity::new(4, 100);
        let mut a = c.enter("a", 10, Operation::Image).unwrap();
        assert!(a.try_start());
        let mut b = c.enter("b", 10, Operation::Image).unwrap();
        assert!(!b.try_start());
        let mut chat = c.enter("chat", 10, Operation::Chat).unwrap();
        assert!(chat.try_start());
        drop(a);
        assert!(b.try_start());
    }

    #[test]
    fn media_lanes_run_concurrently_and_close_independently() {
        let c = Capacity::new(2, 2);
        let mut image = c.enter("a", 1, Operation::Image).unwrap();
        assert!(image.try_start());
        let mut next_image = c.enter("b", 1, Operation::Image).unwrap();
        assert!(!next_image.try_start());
        let mut video = c.enter("a", 1, Operation::Video).unwrap();
        assert!(video.try_start());
        let mut next_video = c.enter("b", 1, Operation::Video).unwrap();
        assert!(!next_video.try_start());
        assert!(c.closed_lanes().is_empty());
        c.close_lane(Operation::Video);
        c.close_lane(Operation::Video);
        assert_eq!(c.closed_lanes(), [Operation::Video]);
        drop(video);
        drop(image);
        assert!(next_image.try_start());
        assert!(!next_video.try_start());
        assert!(c.enter("c", 1, Operation::Video).is_none());
    }
}
