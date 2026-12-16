"""First-party signed release and rollback-protected boot approval policy."""

from . import PROFILE
from .strict import canonical, hex_bytes, integer, origin, require, sha256, signed_payload

MANIFEST_DOMAIN = "axiom-direct-release-v1"
POLICY_DOMAIN = "axiom-direct-policy-v1"
CLIENT_CONFIG_DOMAIN = "axiom-direct-client-config-v1"
MAX_CLIENT_CONFIG_LIFETIME = 365 * 86400
_PRICE_RATES = (
    "input_microusd_per_million",
    "cached_input_microusd_per_million",
    "output_microusd_per_million",
    "image_microusd_per_megapixel_step",
    "request_microusd",
)
_OPTIONAL_PRICE_RATES = ("video_microusd_per_second",)


def capabilities(manifest):
    value = manifest.get("capabilities", ["chat", "image"])
    require(isinstance(value, list) and len(value) <= 5 and all(isinstance(item, str) for item in value)
            and value == sorted(set(value))
            and bool(set(value) & {"chat", "image", "video"}) and set(value) <= {"chat", "image", "tools", "video", "vision"},
            "invalid signed workload capabilities")
    return value


def policy_expiration(issued_at, lifetime):
    """A zero lifetime explicitly signs permanent release approval."""
    integer(issued_at)
    integer(lifetime, 0, 7*86400)
    require(lifetime == 0 or lifetime >= 300, "policy lifetime must be zero or 300–604800 seconds")
    return issued_at + lifetime if lifetime else None


def verify_release(manifest_document, policy_document, publisher_key, worker, now, minimum_sequence):
    manifest, raw = signed_payload(manifest_document, publisher_key, MANIFEST_DOMAIN)
    policy, _ = signed_payload(policy_document, publisher_key, POLICY_DOMAIN)
    require(isinstance(manifest, dict) and set(manifest) - {"capabilities"} == {"schema", "generation", "worker_id",
            "origin", "model_manifest", "rootfs", "source_sha256", "boot", "engine_config_sha256", "build"},
            "invalid direct release manifest")
    capabilities(manifest)
    require(manifest["schema"] == MANIFEST_DOMAIN and sha256(raw) == worker["deployment_digest"],
            "direct release digest mismatch")
    integer(manifest["generation"], 1)
    build = manifest["build"]
    require(isinstance(build, dict) and set(build) == {"kind", "base_image", "builder_image_sha256", "recipe_sha256"}
            and build["kind"] == "local-oci", "tenant-controlled trusted build provenance required")
    import re
    require(isinstance(build["base_image"], str) and re.fullmatch(
        r"docker.io/library/ubuntu@sha256:[0-9a-f]{64}", build["base_image"]), "pinned official OS base required")
    hex_bytes(build["builder_image_sha256"], 32)
    hex_bytes(build["recipe_sha256"], 32)
    hex_bytes(manifest["worker_id"], 16)
    origin(manifest["origin"])
    for key in ("model_manifest", "source_sha256", "engine_config_sha256"):
        hex_bytes(manifest[key], 32)
    require(worker["model_manifest"] == manifest["model_manifest"] and worker["worker_id"] == manifest["worker_id"]
            and worker["logical_origin"] == manifest["origin"], "worker/release mismatch")
    rootfs = manifest["rootfs"]
    require(isinstance(rootfs, dict) and set(rootfs) == {"root_hash", "salt", "data_bytes"},
            "verity-protected guest root required")
    hex_bytes(rootfs["root_hash"], 32)
    hex_bytes(rootfs["salt"], 32)
    integer(rootfs["data_bytes"], 4096, 200 * 1024**3)
    require(rootfs["data_bytes"] % 4096 == 0, "verity block alignment")
    boot = manifest["boot"]
    require(isinstance(boot, dict) and set(boot) == {"firmware_sha256", "kernel_sha256", "vcpus", "vcpu_sig", "guest_features"},
            "complete measured boot description required")
    hex_bytes(boot["firmware_sha256"], 32)
    hex_bytes(boot["kernel_sha256"], 32)
    integer(boot["vcpus"], 1, 360)
    integer(boot["vcpu_sig"], 1, 2**32-1)
    integer(boot["guest_features"], 0, 2**64-1)
    require(isinstance(policy, dict) and set(policy) == {"schema", "sequence", "issued_at", "expires_at",
            "minimum_generation", "releases", "revoked_deployments", "amd", "nvidia_anchors"},
            "invalid direct trust policy")
    require(policy["schema"] == POLICY_DOMAIN, "wrong policy schema")
    integer(policy["sequence"], max(1, minimum_sequence))
    issued = integer(policy["issued_at"])
    require(issued <= now + 30, "direct policy issued in the future")
    # Null is explicit signed approval without a calendar deadline. Existing
    # timed policies keep their original expiry checks; omission is invalid.
    if policy["expires_at"] is not None:
        expires = integer(policy["expires_at"])
        require(now < expires and 0 < expires-issued <= 7*86400, "expired/invalid direct policy")
    require(manifest["generation"] >= integer(policy["minimum_generation"], 1), "revoked release generation")
    revoked = policy["revoked_deployments"]
    require(isinstance(revoked, list) and len(revoked) <= 1024, "invalid release revocations")
    for item in revoked:
        hex_bytes(item, 32)
    require(worker["deployment_digest"] not in revoked, "revoked deployment")
    releases = policy["releases"]
    require(isinstance(releases, list) and 1 <= len(releases) <= 64, "approved measured releases required")
    accepted = []
    for entry in releases:
        require(isinstance(entry, dict) and set(entry) == {"deployment_digest", "measurement"}, "invalid boot policy entry")
        hex_bytes(entry["deployment_digest"], 32)
        hex_bytes(entry["measurement"], 48)
        if entry["deployment_digest"] == worker["deployment_digest"]:
            accepted.append(entry["measurement"])
    require(accepted and len(set(accepted)) == len(accepted), "deployment has no approved launch measurement")
    anchors = policy["nvidia_anchors"]
    require(isinstance(anchors, list) and 1 <= len(anchors) <= 8, "installed NVIDIA roots required")
    for anchor in anchors:
        hex_bytes(anchor, 32)
    return manifest, policy, accepted


def validate_price(price, *, fixed_request_only=False):
    import re
    required_keys = set(_PRICE_RATES) | {"version", "currency"}
    allowed_keys = required_keys | set(_OPTIONAL_PRICE_RATES)
    require(isinstance(price, dict) and required_keys <= set(price) <= allowed_keys,
            "invalid price snapshot")
    require(isinstance(price["version"], str) and bool(re.fullmatch(r"[A-Za-z0-9._-]{1,64}", price["version"]))
            and price["currency"] == "USD", "invalid price identity")
    for field in _PRICE_RATES:
        integer(price[field])
    for field in _OPTIONAL_PRICE_RATES:
        if field in price:
            integer(price[field])
    if fixed_request_only:
        require(all(price[field] == 0 for field in _PRICE_RATES if field != "request_microusd"),
                "fixed or per-second video price required")
    else:
        require(price.get("video_microusd_per_second", 0) == 0,
                "video_microusd_per_second is only valid for video prices")
    return price


def verify_client_config(document, publisher_key, now, minimum_sequence=1):
    import ipaddress
    cfg, raw = signed_payload(document, publisher_key, CLIENT_CONFIG_DOMAIN)
    required = {
        "schema", "sequence", "issued_at", "expires_at", "origin", "model_manifest",
        "minimum_policy_sequence", "account_origin", "account_issuer_key", "image_price",
        "maximum_charge_microusd", "chat", "vision", "tools", "image_generation", "video_generation",
    }
    optional = {
        "connect_ip", "chat_price", "video_price", "video_multi_aspect",
        "video_presets", "reference_webp", "binary_exchange",
        "image_quality_modes", "image_ultra_enabled",
    }
    require(isinstance(cfg, dict) and required <= set(cfg) <= required | optional,
            "invalid direct client config schema")
    require(cfg["schema"] == CLIENT_CONFIG_DOMAIN, "wrong direct client config schema")
    integer(cfg["sequence"], max(1, minimum_sequence))
    issued = integer(cfg["issued_at"])
    require(issued <= now + 30, "direct client config issued in the future")
    if cfg["expires_at"] is not None:
        expires = integer(cfg["expires_at"])
        require(now < expires and 0 < expires - issued <= MAX_CLIENT_CONFIG_LIFETIME,
                "expired/invalid direct client config")
    origin(cfg["origin"])
    if cfg.get("connect_ip") is not None:
        require(isinstance(cfg["connect_ip"], str), "invalid connect_ip")
        ipaddress.ip_address(cfg["connect_ip"])
    hex_bytes(cfg["model_manifest"], 32)
    integer(cfg["minimum_policy_sequence"], 1)
    origin(cfg["account_origin"])
    hex_bytes(cfg["account_issuer_key"], 32)
    for flag in ("chat", "vision", "tools", "image_generation", "video_generation"):
        require(type(cfg[flag]) is bool, f"invalid boolean {flag}")
    require(cfg["chat"] or cfg["image_generation"] or cfg["video_generation"],
            "at least one primary capability required")
    require((not cfg["vision"] and not cfg["tools"]) or cfg["chat"],
            "vision and tools require chat capability")
    if cfg["chat"]:
        require(cfg.get("chat_price") is not None, "chat price required")
        validate_price(cfg["chat_price"])
    elif cfg.get("chat_price") is not None:
        validate_price(cfg["chat_price"])
    validate_price(cfg["image_price"])
    multi_aspect = cfg.get("video_multi_aspect", False)
    require(type(multi_aspect) is bool and (not multi_aspect or cfg["video_generation"]),
            "video presets require video generation")
    video_presets = cfg.get("video_presets")
    if video_presets is not None:
        allowed_presets = {
            "h3-ref2va-1x1-5s-v2",
            "h3-ref2va-16x9-5s-v2",
            "h3-ref2va-9x16-5s-v2",
            "h3-ref2va-4x3-5s-v2",
            "h3-ref2va-3x4-5s-v2",
            "h3-ref2va-3x2-5s-v2",
            "h3-ref2va-2x3-5s-v2",
            *(
                f"h3-ref2va-{aspect}-{secs}s-v3"
                for aspect in ("1x1", "16x9", "9x16", "4x3", "3x4", "3x2", "2x3")
                for secs in (3, 5, 8, 10)
            ),
        }
        require(
            isinstance(video_presets, list)
            and len(video_presets) > 0
            and cfg["video_generation"]
            and multi_aspect
            and all(isinstance(p, str) and p in allowed_presets for p in video_presets)
            and len(set(video_presets)) == len(video_presets)
            and ("h3-ref2va-1x1-5s-v2" in video_presets or "h3-ref2va-1x1-5s-v3" in video_presets),
            "invalid video_presets configuration",
        )
    reference_webp = cfg.get("reference_webp", False)
    require(type(reference_webp) is bool and (not reference_webp or cfg["image_generation"] or cfg["video_generation"]),
            "WebP references require image or video generation")
    binary_exchange = cfg.get("binary_exchange", False)
    require(type(binary_exchange) is bool, "invalid boolean binary_exchange")
    image_quality_modes = cfg.get("image_quality_modes", False)
    require(type(image_quality_modes) is bool and (not image_quality_modes or cfg["image_generation"]),
            "image quality modes require image generation")
    image_ultra_enabled = cfg.get("image_ultra_enabled", False)
    require(type(image_ultra_enabled) is bool and (not image_ultra_enabled or image_quality_modes),
            "image ultra mode requires image quality modes")
    if cfg["video_generation"]:
        require(cfg.get("video_price") is not None, "video price required")
        validate_price(cfg["video_price"], fixed_request_only=True)
    elif cfg.get("video_price") is not None:
        validate_price(cfg["video_price"])
    integer(cfg["maximum_charge_microusd"])
    return cfg, raw
