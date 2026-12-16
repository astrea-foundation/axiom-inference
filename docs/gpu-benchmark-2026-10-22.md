# H100 SXM and RTX PRO 6000 Server benchmark

Measured on Vast on October 22, 2026 Pacific time (October 23 UTC). H100 is
1.70–1.77 times faster for text with vLLM compilation and CUDA graphs enabled.
RTX PRO 6000 takes 31% less time for 1024×1024 image generation. These are
measurements of the selected engines and models on one rental of each type;
they do not qualify a confidential deployment on Phala, Chutes, or Tinfoil.

The original chart, machine-readable summary and generated-image evidence are
not retained in this repository. The tables and methodology below preserve the
historical measurements; this source checkout cannot independently reproduce
or inspect the omitted artifacts.

Both workers kept the LLM and image model resident. Text and image requests ran
in separate phases over loopback HTTP. The four-request text phase used four
simultaneous streams on one GPU. No private user data was used.

| Setting | Value |
| --- | --- |
| H100 | H100 SXM, 80 GB HBM3, 700 W limit; driver 610.57.04 |
| RTX | RTX PRO 6000 Blackwell Server Edition, 96 GB, 600 W limit; driver 580.178.04 |
| LLM | `munekazu/Huihui-Qwen3.8-27B-abliterated-FP8` |
| LLM revision | `badcb1961b646b3bdf1fc9ebdd9727826a55a48f` |
| vLLM image | `vllm/vllm-openai:v0.32.0@sha256:befccf0e7e4089aa23926bb6f887a85c0d46c2a99e6de5c5ffdf5cb7957c5b34` |
| Text workload | Coding review; medium reasoning; exactly 512 generated tokens, EOS ignored |
| Sampling | Temperature 0.6, top-p 0.95, seed 42 |
| KV cache | 12 GiB explicitly allocated, FP8; prefix caching disabled |
| Serving bounds | 32,768 maximum sequence length; 4 sequences; 2,048 batched tokens |
| Image model | Qwen-Image-2.1-Turbo Q8_0 and the project's uncensored Q8_0 encoder |
| Image runtime | stable-diffusion.cpp `68285df319457e2d79310b48513e4ba1bf8ebe9a`, compiled for SM90 / SM120 |
| Image sampling | 8 Euler steps, CFG 1, the deployment's fixed sigma sequence |
| Threads | `OMP_NUM_THREADS=8` on both hosts |

All 23 model/tokenizer files outside Hugging Face download metadata had matching
sizes and SHA-256 hashes. Actual text input counts were 923, 8,092, and 24,476
tokens. The report generator also checks matching input hashes, output counts,
image prompts, seeds, sizes, runtime versions, graph capture evidence, and
confirmed rental deletion.

There were three measured trials at each text length, following a warmup.
Concurrent text used three measured batches of four requests, after one warmup
batch. Text decode speed is `(completion_tokens - 1) / (last_chunk - first_chunk)`;
total response time includes prefill and stream completion. First-token latency
means the first streamed reasoning or answer text, and is not latency to the
first final-answer token. Fixed-length generation measures speed, not coding
accuracy or time to a naturally completed answer.

| Input tokens | H100 output tokens/s | RTX output tokens/s | H100 first token | RTX first token | H100 512-token response | RTX 512-token response |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 923 | 78.12 | 44.16 | 0.177 s | 0.181 s | 6.72 s | 11.75 s |
| 8,092 | 76.57 | 44.52 | 0.594 s | 0.911 s | 7.27 s | 12.39 s |
| 24,476 | 74.62 | 43.90 | 1.882 s | 3.031 s | 8.73 s | 14.67 s |

At four concurrent 8,092-token requests, total output throughput, including
prefill, was **219.22 tokens/s on H100** and **127.39 tokens/s on RTX**. Median
first-token latency within these batches was 1.452 s and 2.257 s respectively.

Image trials used fresh prompts, with no conditioning cache hits: five measured
trials at 1024×1024 and three at each other size. Dimensions and PNG headers were
checked, and both 1024×1024 sample images were visually inspected. Timings include
job submission, polling at 50 ms intervals, and retrieving the PNG over loopback.

| Resolution | H100 median | H100 observed range | RTX median | RTX observed range |
| --- | ---: | ---: | ---: | ---: |
| 512×512 | 1.368 s | 1.367–1.371 s | 1.003 s | 1.001–1.005 s |
| 1024×1024 | 5.623 s | 5.608–5.665 s | 3.854 s | 3.850–3.900 s |
| 1536×1536 | 15.358 s | 15.280–15.469 s | 11.591 s | 11.483–11.822 s |

The initial image phase reused one prompt. Its separate results remain in
`benchmark.json` under `image`. After detecting automatic conditioning reuse,
the fresh-prompt phase was added under `image_fresh_prompt`, with an assertion
that the image log recorded zero new conditioning cache hits. These fresh
results supply the primary chart. A further 1024×1024 image request succeeded
on each host after the graph-enabled LLM restart, confirming both engines could
still serve in that configuration.

The deployment's `--enforce-eager` option at the time of this Vast benchmark substantially changes text
performance. Both profiles are preserved:

| Input tokens | H100 eager | H100 compiled/graphs | RTX eager | RTX compiled/graphs |
| ---: | ---: | ---: | ---: | ---: |
| 923 | 15.65 tokens/s | 78.12 tokens/s | 20.14 tokens/s | 44.16 tokens/s |
| 8,092 | 16.55 tokens/s | 76.57 tokens/s | 19.99 tokens/s | 44.52 tokens/s |
| 24,476 | 15.65 tokens/s | 74.62 tokens/s | 19.83 tokens/s | 43.90 tokens/s |

The optimized pass removes `--enforce-eager` and uses vLLM's default compilation
and CUDA graph selection. Capturing PIECEWISE and FULL graphs was confirmed in
both logs. Its `--gpu-memory-utilization 0.70` leaves startup headroom for an
already-resident image engine; the KV allocation remains explicitly 12 GiB.
An initial graph startup attempt using the default 0.92 fraction failed the
free-memory check. The successful pass uses 0.70 on both GPUs. These flags are
implemented in the now-retired benchmark harness; the production startup script
still requires its own release qualification with that configuration.

GPU samples were taken every 500 ms. The initial image/text phase observed
67.95 GiB peak on H100 and 68.27 GiB on RTX. The optimized text phase, including
its final image check, observed 62.81 GiB and 64.23 GiB. These are sampled peaks,
not allocator guarantees. The phases use different maximum image resolutions,
so the figures do not establish memory savings from CUDA graphs. The separate fresh-prompt image followup was outside
the sampler interval. Both hosts ran the specified workload without RAM KV
offload. CPU models, quotas, and drivers differ between the two rentals; repeat
qualification on the selected provider before treating the figures as a service
latency guarantee.

For the previous hosting comparison, current public rates are $1.80/hour for
Chutes' RTX and $3.08/hour for Phala's on-demand H100. At the measured four-request
text throughput, those imply approximately $3.92 and $3.90 per million generated
tokens in GPU runtime respectively, assuming the measured load stays saturated.
This is an extrapolation from the Vast timings; it excludes idle time, other
services, deployment fees, and provider performance differences. The RTX has a
larger advantage for image cost. Sources: [Chutes pricing](https://chutes.ai/pricing)
and [Phala GPU marketplace](https://phala.com/gpu-tee).

Vast rental 57298413 (RTX) was confirmed destroyed at **2026-10-23 01:22:18 UTC**,
and rental 57298410 (H100) at **01:23:13 UTC**. That is **6:22:18 p.m.** and
**6:23:13 p.m. PDT on October 22**. Both had verified provider deletion jobs for
02:00 UTC and independent local/remote watchdogs. Their recorded lifetimes were
31m50s and 32m46s. A final provider listing contained no instances. Runtime rental
cost is estimated at $3.04 in total from the quoted hourly rates, excluding
bandwidth fees.

The Vast rental orchestration, benchmark-only workload scripts and report
generator have been retired. The recorded results and charts remain historical
evidence of these specific runs. They do not describe a supported deployment or
a current rental workflow.
