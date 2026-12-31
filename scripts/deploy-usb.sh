#!/usr/bin/env bash
set -euo pipefail

label=PULZARWIN
mount_point=
profile=release
silent=false
no_nested=false
no_windows_guest=false
vtpm=false
xhci=false
overlay=false
trusted_guest=false
pmu_passthrough=false
pciconf_capture=false
pciconf_spoof=false
with_tools=false

usage() {
    echo "Usage: $0 [--label LABEL|--mount-point PATH] [--debug] [--silent]"
    echo "       [--no-nested] [--no-windows-guest] [--vtpm] [--xhci] [--overlay]"
    echo "       [--trusted-guest] [--pmu-passthrough] [--pciconf-capture]"
    echo "       [--pciconf-spoof] [--with-tools]"
}

while (($#)); do
    case "$1" in
        --label) label=${2:?missing value for --label}; shift 2 ;;
        --mount-point) mount_point=${2:?missing value for --mount-point}; shift 2 ;;
        --debug) profile=debug; shift ;;
        --silent) silent=true; shift ;;
        --no-nested) no_nested=true; shift ;;
        --no-windows-guest) no_windows_guest=true; shift ;;
        --vtpm) vtpm=true; shift ;;
        --xhci) xhci=true; shift ;;
        --overlay) overlay=true; shift ;;
        --trusted-guest) trusted_guest=true; shift ;;
        --pmu-passthrough) pmu_passthrough=true; shift ;;
        --pciconf-capture) pciconf_capture=true; shift ;;
        --pciconf-spoof) pciconf_spoof=true; shift ;;
        --with-tools) with_tools=true; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo_root"

if [[ -z "$mount_point" ]]; then
    mount_point=$(findmnt -rn -o TARGET -S "LABEL=$label" | head -n 1)
fi
if [[ -z "$mount_point" || ! -d "$mount_point" ]]; then
    echo "no mounted volume found for label '$label'" >&2
    echo "mount it first or use --mount-point /path/to/mount" >&2
    exit 1
fi

features=()
if [[ "$no_windows_guest" == false ]]; then features+=(hv-loader/windows-guest); fi
if [[ "$no_nested" == false ]]; then features+=(hv-loader/nested hv-core/nested); fi
if [[ "$silent" == true ]]; then features+=(hv-loader/quiet hv-core/quiet); else features+=(hv-loader/efifb hv-core/efifb); fi
if [[ "$vtpm" == true ]]; then features+=(hv-core/vtpm); fi
if [[ "$xhci" == true ]]; then features+=(hv-core/xhci); fi
if [[ "$overlay" == true ]]; then features+=(hv-core/overlay); fi
if [[ "$trusted_guest" == true ]]; then features+=(hv-core/trusted-guest); fi
if [[ "$pmu_passthrough" == true ]]; then features+=(hv-core/pmu-passthrough); fi
if [[ "$pciconf_capture" == true ]]; then features+=(hv-core/pciconf-capture); fi
if [[ "$pciconf_spoof" == true ]]; then features+=(hv-core/pciconf-spoof); fi

cargo_args=(build)
if [[ "$profile" == release ]]; then cargo_args+=(--release); fi
cargo_args+=(-p hv-loader -p hv-core --features "$(IFS=,; echo "${features[*]}")")
echo "==> target: $mount_point"
echo "==> cargo ${cargo_args[*]}"
cargo "${cargo_args[@]}"

efi_boot="$mount_point/EFI/BOOT"
mkdir -p "$efi_boot"
out="$repo_root/target/x86_64-unknown-uefi/$profile"
install -m 0644 "$out/hv-loader.efi" "$efi_boot/BOOTX64.EFI"
install -m 0644 "$out/hv-core.efi" "$mount_point/pulzar.efi"

if [[ "$with_tools" == true ]]; then
    cargo build --release -p hv-log -p kprobe-tool -p ntos-tool -p tpm-nv
    for tool in hv-log kprobe ntos tpm-nv; do
        install -m 0755 "$repo_root/target/release/$tool" "$mount_point/$tool"
    done
fi

sync
echo "deployed Pulzar to $mount_point"
