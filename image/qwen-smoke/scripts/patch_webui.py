#!/usr/bin/env python3
"""Preserve the configured Turbo schedule for empty WebUI sigma lists."""
from pathlib import Path

root = Path(__file__).resolve().parents[1]
path = root / "runtime/examples/server/routes_sdcpp.cpp"
source = path.read_text()
start = source.index("static bool parse_img_gen_request(")
end = source.index("static bool parse_vid_gen_request(", start)
function = source[start:end]
anchor = '    std::string output_format = body.value("output_format", "png");'
patch = """    if (request.gen_params.custom_sigmas.empty()) {
        request.gen_params.custom_sigmas = runtime.default_gen_params->custom_sigmas;
    }

"""
if patch in function:
    print("WebUI Turbo schedule compatibility fix is already applied.")
elif function.count(anchor) != 1:
    raise RuntimeError("Unexpected server source; refusing to apply the fix.")
else:
    function = function.replace(anchor, patch + anchor, 1)
    path.write_text(source[:start] + function + source[end:])
    print("Applied the WebUI Turbo schedule compatibility fix.")
