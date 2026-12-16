use axiom_pool_protocol::{
    authorization::{self, ClientKey},
    crypto::{Identity, RequestContext},
    strict,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use proptest::prelude::*;

#[test]
fn swapped_responses_cannot_reach_plaintext() {
    let worker = Identity::from_bytes(&[1; 32]).unwrap();
    let (a, ca) = RequestContext::seal(&worker.public_key, b"secret A").unwrap();
    let (b, cb) = RequestContext::seal(&worker.public_key, b"secret B").unwrap();
    let (_, mut wa) = worker.open(&a).unwrap();
    let (_, mut wb) = worker.open(&b).unwrap();
    let ra = wa.frame(b"answer A").unwrap();
    let rb = wb.frame(b"answer B").unwrap();
    assert!(
        ca.response(&hex::encode(wa.nonce))
            .unwrap()
            .push(&rb)
            .is_err()
    );
    assert!(
        cb.response(&hex::encode(wb.nonce))
            .unwrap()
            .push(&ra)
            .is_err()
    );
}
#[test]
fn wrong_worker_and_request_tampering_fail() {
    let worker = Identity::from_bytes(&[2; 32]).unwrap();
    let wrong = Identity::from_bytes(&[3; 32]).unwrap();
    let (request, _) = RequestContext::seal(&worker.public_key, b"private").unwrap();
    assert!(wrong.open(&request).is_err());
    let mut modified = request.clone();
    let mut body = STANDARD.decode(&modified.body).unwrap();
    body[8] ^= 1;
    modified.body = STANDARD.encode(&body);
    assert!(worker.open(&modified).is_err());
    body.extend_from_slice(&[0; 20]);
    modified.body = STANDARD.encode(body);
    assert!(worker.open(&modified).is_err());
}
#[test]
fn replay_order_truncation_and_nonce_substitution_fail() {
    for mode in 0..4 {
        let worker = Identity::from_bytes(&[4; 32]).unwrap();
        let (request, context) = RequestContext::seal(&worker.public_key, b"private").unwrap();
        let (_, mut writer) = worker.open(&request).unwrap();
        let first = writer.frame(b"one\n").unwrap();
        let second = writer.frame(b"two\n").unwrap();
        let mut reader = context
            .response(&hex::encode(if mode == 3 { [0; 32] } else { writer.nonce }))
            .unwrap();
        match mode {
            0 => {
                assert!(reader.push(&second).is_err());
            }
            1 => {
                reader.push(&first).unwrap();
                assert!(reader.push(&first).is_err());
            }
            2 => {
                reader.push(&first[..first.len() - 1]).unwrap();
                assert!(reader.finish().is_err());
            }
            _ => {
                assert!(reader.push(&first).is_err());
            }
        }
    }
}
#[test]
fn duplicate_keys_are_rejected_at_every_depth() {
    for raw in [
        r#"{"a":1,"a":2}"#,
        r#"{"outer":{"user":"A","user":"B"}}"#,
        r#"[{"a":1,"a":2}]"#,
        r#"{"a":1} {"b":2}"#,
    ] {
        assert!(strict::decode::<serde_json::Value>(raw.as_bytes()).is_err());
    }
}
#[test]
fn proof_is_bound_to_key_token_worker_uri_and_payload() {
    let key = p256::ecdsa::SigningKey::from_bytes((&[5; 32]).into()).unwrap();
    let wrong = p256::ecdsa::SigningKey::from_bytes((&[6; 32]).into()).unwrap();
    let jkt = ClientKey::from_signing(&key).thumbprint().unwrap();
    let proof = authorization::proof(
        &key,
        "grant",
        "https://worker/v1/exchange",
        "worker-key",
        "payload",
        1000,
    )
    .unwrap();
    for offset in [0, 61, authorization::MAX_PROOF_AGE_SECS] {
        assert!(
            authorization::verify(
                &proof,
                &jkt,
                "grant",
                "https://worker/v1/exchange",
                "worker-key",
                "payload",
                1000 + offset
            )
            .is_ok()
        );
    }
    for (j, t, u, w, p, n) in [
        (
            ClientKey::from_signing(&wrong).thumbprint().unwrap(),
            "grant",
            "https://worker/v1/exchange",
            "worker-key",
            "payload",
            1000,
        ),
        (
            jkt.clone(),
            "other",
            "https://worker/v1/exchange",
            "worker-key",
            "payload",
            1000,
        ),
        (
            jkt.clone(),
            "grant",
            "https://other/v1/exchange",
            "worker-key",
            "payload",
            1000,
        ),
        (
            jkt.clone(),
            "grant",
            "https://worker/v1/exchange",
            "other",
            "payload",
            1000,
        ),
        (
            jkt.clone(),
            "grant",
            "https://worker/v1/exchange",
            "worker-key",
            "modified",
            1000,
        ),
        (
            jkt.clone(),
            "grant",
            "https://worker/v1/exchange",
            "worker-key",
            "payload",
            1000 + authorization::MAX_PROOF_AGE_SECS + 1,
        ),
    ] {
        assert!(authorization::verify(&proof, &j, t, u, w, p, n).is_err());
    }
}
proptest! {
    #[test]
    fn arbitrary_fragmentation_authenticates_exact_bytes(width in 1usize..100, bytes in proptest::collection::vec(any::<u8>(),0..4096)) {
        let worker=Identity::from_bytes(&[1;32]).unwrap();
        let (request,context)=RequestContext::seal(&worker.public_key,b"private").unwrap();
        let (_,mut writer)=worker.open(&request).unwrap(); let wire=writer.frame(&bytes).unwrap();
        let mut reader=context.response(&hex::encode(writer.nonce)).unwrap(); let mut output=Vec::new();
        for fragment in wire.chunks(width) { for frame in reader.push(fragment).unwrap() { output.extend_from_slice(&frame.plaintext); } }
        reader.finish().unwrap(); prop_assert_eq!(output,bytes);
    }
}

#[cfg(feature = "test-fixture")]
#[test]
fn context_length_exceeded_rejection_requires_pre_output_chat_and_zero_retry() {
    use axiom_pool_protocol::{
        frames::{FrameVerifier, Transcript, text_delta},
        test_support::Fixture,
        types::Operation,
    };

    let f = Fixture::new();
    let crypto = Identity::from_bytes(&[10; 32]).unwrap();

    // Valid: Chat + retry_after_secs == 0 before any output
    let grant = f.grant("ctx-account", 1000);
    let (request, context, binding) = f.request(&grant, "too long", 1000);
    let (_, mut reply) = crypto.open(&request).unwrap();
    let nonce = hex::encode(reply.nonce);
    let mut reader = context.response(&nonce).unwrap();
    let mut verifier = FrameVerifier::new(
        grant.binding.clone(),
        &binding,
        &request.digest().unwrap(),
        &reply.nonce,
    )
    .unwrap();
    let mut transcript = Transcript::new(&binding, &request.digest().unwrap());
    let wire = reply
        .frame(
            &transcript
                .frame(
                    "rejected",
                    serde_json::json!({"code":"CONTEXT_LENGTH_EXCEEDED","retry_after_secs":0}),
                )
                .unwrap(),
        )
        .unwrap();
    for opened in reader.push(&wire).unwrap() {
        verifier.push(&opened).unwrap();
    }
    reader.finish().unwrap();
    let rej = verifier.rejection().unwrap().unwrap();
    assert_eq!(rej.code, "CONTEXT_LENGTH_EXCEEDED");
    assert_eq!(rej.retry_after_secs, 0);
    assert!(verifier.finish().is_err());

    // Invalid: non-zero retry_after_secs
    let grant = f.grant("ctx-nonzero", 1000);
    let (request, context, binding) = f.request(&grant, "too long", 1000);
    let (_, mut reply) = crypto.open(&request).unwrap();
    let mut reader = context.response(&hex::encode(reply.nonce)).unwrap();
    let mut verifier = FrameVerifier::new(
        grant.binding,
        &binding,
        &request.digest().unwrap(),
        &reply.nonce,
    )
    .unwrap();
    let mut transcript = Transcript::new(&binding, &request.digest().unwrap());
    let wire = reply
        .frame(
            &transcript
                .frame(
                    "rejected",
                    serde_json::json!({"code":"CONTEXT_LENGTH_EXCEEDED","retry_after_secs":2}),
                )
                .unwrap(),
        )
        .unwrap();
    for opened in reader.push(&wire).unwrap() {
        assert!(verifier.push(&opened).is_err());
    }

    // Invalid: non-Chat operation
    let mut grant = f.grant("ctx-image", 1000);
    grant.binding.operation = Operation::Image;
    let (request, context, binding) = f.request_input(
        &grant,
        axiom_pool_protocol::types::Input::Image {
            prompt: "draw".into(),
            references: vec![],
            uncensored: false,
            width: 256,
            height: 256,
            steps: 8,
            seed: 1,
        },
        1000,
    );
    let (_, mut reply) = crypto.open(&request).unwrap();
    let mut reader = context.response(&hex::encode(reply.nonce)).unwrap();
    let mut verifier = FrameVerifier::new(
        grant.binding,
        &binding,
        &request.digest().unwrap(),
        &reply.nonce,
    )
    .unwrap();
    let mut transcript = Transcript::new(&binding, &request.digest().unwrap());
    let wire = reply
        .frame(
            &transcript
                .frame(
                    "rejected",
                    serde_json::json!({"code":"CONTEXT_LENGTH_EXCEEDED","retry_after_secs":0}),
                )
                .unwrap(),
        )
        .unwrap();
    for opened in reader.push(&wire).unwrap() {
        assert!(verifier.push(&opened).is_err());
    }

    // Invalid: after output_started
    let grant = f.grant("ctx-after-output", 1000);
    let (request, context, binding) = f.request(&grant, "hi", 1000);
    let (_, mut reply) = crypto.open(&request).unwrap();
    let mut reader = context.response(&hex::encode(reply.nonce)).unwrap();
    let mut verifier = FrameVerifier::new(
        grant.binding,
        &binding,
        &request.digest().unwrap(),
        &reply.nonce,
    )
    .unwrap();
    let mut transcript = Transcript::new(&binding, &request.digest().unwrap());
    let delta = reply
        .frame(&transcript.frame("text_delta", text_delta("hi")).unwrap())
        .unwrap();
    for opened in reader.push(&delta).unwrap() {
        verifier.push(&opened).unwrap();
    }
    let rej_wire = reply
        .frame(
            &transcript
                .frame(
                    "rejected",
                    serde_json::json!({"code":"CONTEXT_LENGTH_EXCEEDED","retry_after_secs":0}),
                )
                .unwrap(),
        )
        .unwrap();
    for opened in reader.push(&rej_wire).unwrap() {
        assert!(verifier.push(&opened).is_err());
    }
}
