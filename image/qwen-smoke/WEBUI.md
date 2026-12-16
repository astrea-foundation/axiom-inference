# Qwen WebUI on the 4090 PC

Open <http://localhost:8080/> on the Mac. The server runs on your SSH-accessible
GPU host in `~/axiom-qwen-smoke` and listens on `127.0.0.1:8080`.
The Mac forwards that port through SSH. Set `AXIOM_4090_SSH_TARGET=user@gpu-host`
in the launcher's environment, or create the private, Git-ignored file
`image/.local/4090.json` containing `{"ssh_target": "user@gpu-host"}`.

Double-click `image/Open 4090 WebUI.command` to start the server, reconnect the
tunnel, and open the browser. The tunnel is managed by the Mac LaunchAgent
`com.axiom.qwen4090-tunnel` and reconnects automatically.

The model bundle is defined in `config/models-q8.json`: Qwen Image 2.1 Turbo
Q8 diffusion weights, the Q8 uncensored encoder, the vision projector, and the
Qwen Image 2.1 VAE. Defaults are 1024 × 1024, batch 1, 8 steps, CFG 1, Euler,
the fixed Turbo sigma schedule, and tiled VAE processing with 512-pixel tiles
and 50% overlap. Earlier standalone tests also passed at 1280 × 1280 with
tiled VAE processing.

`alpacasv2.safetensors` is installed in the PC's `~/axiom-qwen-smoke/loras/`.
In the WebUI, expand **LoRA**, click **Add LoRA**, select **alpacasv2**, and set
the multiplier. The native WebUI API uses this selector for LoRA configuration.

Manage the server from the Mac:

```bash
ssh user@gpu-host 'systemctl --user start axiom-qwen-webui.service'
ssh user@gpu-host 'systemctl --user restart axiom-qwen-webui.service'
ssh user@gpu-host 'systemctl --user stop axiom-qwen-webui.service'
```

The service restarts on failure. Its stdout/stderr are discarded and core dumps
are disabled. It is started on demand by the launcher rather than enabled at PC
boot.

To rebuild the installed runtime on the PC:

```bash
cd ~/axiom-qwen-smoke
git -C runtime submodule update --init --depth 1 examples/server/frontend
python3 scripts/patch_webui.py
cmake -S runtime -B runtime/build -DSD_SERVER_BUILD_FRONTEND=ON
cmake --build runtime/build --target sd-server --parallel 8
systemctl --user restart axiom-qwen-webui.service
```

The compatibility patch preserves the configured Turbo sigma schedule when the
stock WebUI submits an empty sigma list. Other model and CUDA build settings
remain in the existing CMake cache created by `setup.sh`.
