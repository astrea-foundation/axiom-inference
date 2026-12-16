# Pool pricing and authenticated metering

The controller can set a different versioned price for each model manifest and
operation. Configure `models[].prices.chat` and `models[].prices.image` in its
reviewed configuration; `deploy/controller.example.json` shows the format.
Those example rates are illustrative and have not been activated on a live
service. Qualified deployments require explicit prices, including an explicit
all-zero price for a free offering.

All money uses integer microUSD: `1_000_000` microUSD is US$1. Token rates are
microUSD per million tokens. An input rate of `250_000` means US$0.25 per million
input tokens. Image rates are microUSD per megapixel-step. A rate of `500` charges
`ceil(width × height × steps × 500 / 1_000_000)` microUSD. A 1024 × 1024 image at
8 steps therefore costs 4,195 microUSD, about US$0.004195. The optional
`request_microusd` adds a fixed fee to a successfully completed request.

For example, the text price template is:

```json
{
  "version": "staging-example-1",
  "currency": "USD",
  "input_microusd_per_million": 250000,
  "cached_input_microusd_per_million": 50000,
  "output_microusd_per_million": 1000000,
  "image_microusd_per_megapixel_step": 0,
  "request_microusd": 0
}
```

Change a rate by assigning a new version and restarting the controller with the
reviewed configuration. PostgreSQL retains immutable versions and rejects
reusing a version for different rates on the same model and operation. Each
reservation keeps its complete price snapshot. An in-flight job uses that
snapshot even after the current price changes. `/api/v1/pool/models` exposes the
configured prices; the account-owned `/pool/control` response returns the
reservation's quote and, after settlement, its usage and cost breakdown.

## Financial authorization

Before issuing a grant, the controller reserves a conservative maximum from
the account's unreserved credit under the account ledger lock. It does not
assume any cache hits. Concurrent pool reservations cannot spend the same
credit. Paid pool requests share the existing five-request account admission
limit with the hosted providers, respect payment-review blocks and trial
capacity, and recheck credit at the worker's dispatch boundary.

An insufficient-credit rejection returns HTTP 402 with
`detail.error=insufficient_credit`, safe top-up guidance and the available amount
in `effective_credit_microusd`. Native clients preserve the balance classification
and tell users to top up. Active credit holds count against availability even
when the posted balance is positive. Capacity, payment-review, pricing and
verification failures do not imply that the account is out of balance.

The controller signs the price, version and maximum charge into the grant.
The worker computes its charge from that snapshot and actual engine counts;
the controller recomputes it before debiting the immutable account ledger. The
client independently checks the exact charge after verifying the receipt.
No floating-point or client-supplied cost enters settlement.

Native clients default to a zero per-request charge ceiling. To enable a paid
offering, set `maximum_charge_microusd` in its trusted installed model
configuration. `100000` means US$0.10 per request. The renderer cannot increase
this ceiling. Quotes above it are cancelled before message ciphertext is sent.
The optional native `pricing` snapshot populates the displayed input/output
prices; refresh that metadata when changing the displayed offering price.

## Metadata and recovery

The worker-signed receipt binds usage to the account, session, client key,
request, attempt, reservation, fence, worker boot keys, model manifest, exact
request ciphertext and response transcript. Usage includes:

- total input and output tokens;
- cached input tokens and reasoning tokens when provided by the engine;
- actual image pixels and inference steps;
- the price version and final charge in microUSD.

Cached tokens are a subset of input tokens. Reasoning tokens are a subset of
output tokens. Neither is added to its parent total. Missing optional engine
details count as zero; no cache discount is invented. Malformed, negative,
out-of-budget, wrong-operation or inconsistent counts fail verification.

The backend receives the signed aggregate metadata, never prompts, responses,
reasoning text, images or response-encryption secrets. Existing usage history
retains input/output cost components and the total; image and fixed-fee details
remain available in the pool receipt and the account-owned billing report.
Customer prices do not purport to allocate a GPU hosting invoice precisely
among concurrent jobs. Actual hosting expenditure remains separate operating
cost accounting.
Account spending and API-key usage include pool charges through their durable
attempt and settlement records. Missing or conflicting financial attribution
fails closed instead of silently omitting a debit from those views.

Before successful completion the worker writes the signed receipt atomically
to its private `receipts` directory alongside the boot marker, with private
permissions and a bounded backlog. It retries delivery every 15 seconds.
The client also submits its verified receipt as a second delivery path.
Delivery retries do not execute inference again. A full or unwritable receipt
queue stops new admission; a storage failure after execution quarantines the
worker and leaves the attempt unresolved instead of issuing a successful reply.

Identical receipts settle once in a transaction containing the settlement,
ledger debit, usage event and slot release. Conflicting receipts are rejected.
A receipt for a previously claimed attempt may settle after its worker lease
expires; this never admits a new worker or authorizes a new execution.
Cancellation before claim releases credit. Unknown execution retains its hold
and cannot silently retry, even after a timeout or worker replacement. A signed
successful receipt can reconcile that hold. If the VM and all receipt copies
are lost, operator reconciliation is required; no guessed usage is charged.
Keep the receipt directory on protected persistent storage where the hosting
contract supports it. Ephemeral container storage cannot survive VM destruction.

Paid pool admission remains closed until full workload and key attestation is
qualified; the billing implementation does not weaken that requirement.
