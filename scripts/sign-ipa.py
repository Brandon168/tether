#!/usr/bin/env python3
"""Sign an unsigned Tether.ipa (scripts/build-ipa.sh) with your own Apple certificate, on macOS or Linux.

    scripts/sign-ipa.py IN.ipa OUT.ipa --app-profile Tether.mobileprovision \\
        --tunnel-profile TetherTunnel.mobileprovision (--p12 cert.p12 | --pem cert.pem --key key.pem)

The app and its packet-tunnel extension are signed separately, each with its own provisioning
profile and entitlements, which a VPN extension needs (one profile for every bundle doesn't work).
Signer: rcodesign (https://github.com/indygreg/apple-platform-rs, `cargo install apple-codesign`);
RCODESIGN overrides its path. The .p12 password is read from SIGN_P12_PASSWORD (empty if unset).

Before you build, on developer.apple.com (a paid account; free accounts can't use Network
Extensions, so they get App mode only):
  - an App ID for the app (e.g. com.example.tether) with Network Extensions, App Groups and
    Access Wi-Fi Information, and one for the extension (<app id>.tunnel) with Network Extensions
    and App Groups;
  - an app group (e.g. group.com.example.tether) assigned to both;
  - a profile for each App ID (Ad Hoc with your devices, or Development).
Then build with those names, so Info.plist matches:
    APP_BUNDLE_ID=com.example.tether TETHER_APP_GROUP=group.com.example.tether
(environment variables for scripts/build-ipa.sh, or build settings for xcodebuild).

Entitlements, both bundles: application-identifier, team-identifier, get-task-allow (as the profile
says), keychain-access-groups [TEAM.<app id>], application-groups [Info.plist TetherAppGroup],
networkextension [packet-tunnel-provider]; the app also networking.wifi-info when its profile has it.
"""
import argparse
import os
import plistlib
import shutil
import subprocess
import sys
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path

NE = "com.apple.developer.networking.networkextension"
WIFI = "com.apple.developer.networking.wifi-info"


def fail(msg):
    print(f"sign-ipa: {msg}", file=sys.stderr)
    sys.exit(1)


def read_profile(path):
    der = Path(path).read_bytes()
    out = subprocess.run(["openssl", "cms", "-verify", "-noverify", "-inform", "DER"], input=der, capture_output=True)
    if out.returncode != 0:
        out = subprocess.run(["security", "cms", "-D", "-i", str(path)], capture_output=True) if shutil.which("security") else out
    if out.returncode != 0:
        fail(f"could not read the profile {path}")
    return plistlib.loads(out.stdout)


def allowed(want, prof):
    """What in `want` the profile doesn't allow."""
    bad = []
    for k, v in want.items():
        if k not in prof:
            bad.append(f"{k} is not in the profile")
        elif k in ("keychain-access-groups", "com.apple.security.application-groups", NE):
            pats = prof[k] if isinstance(prof[k], list) else [prof[k]]
            for g in v:
                if not any(g == p or p == "*" or (p.endswith("*") and g.startswith(p[:-1])) for p in pats):
                    bad.append(f"{k}: {g} not allowed by {pats}")
        elif k == "application-identifier":
            p = prof[k]
            if not (p == v or (p.endswith("*") and v.startswith(p[:-1]))):
                bad.append(f"the profile's App ID is {p}, the bundle is {v}")
        elif prof[k] != v:
            bad.append(f"{k} is {prof[k]!r} in the profile, wanted {v!r}")
    return bad


def main():
    ap = argparse.ArgumentParser(description="Sign Tether.ipa with your own certificate.")
    ap.add_argument("src")
    ap.add_argument("dst")
    ap.add_argument("--app-profile", required=True)
    ap.add_argument("--tunnel-profile", help="the extension's profile; without it the extension is removed (App mode only)")
    ap.add_argument("--p12")
    ap.add_argument("--pem")
    ap.add_argument("--key")
    a = ap.parse_args()
    if not a.p12 and not (a.pem and a.key):
        fail("give --p12, or --pem and --key")
    rcodesign = os.environ.get("RCODESIGN") or shutil.which("rcodesign")
    if not rcodesign:
        fail("rcodesign not found (cargo install apple-codesign, or set RCODESIGN)")
    now = datetime.now(timezone.utc)
    with tempfile.TemporaryDirectory(prefix="tether-sign-") as tmp:
        os.chmod(tmp, 0o700)
        work = Path(tmp)
        with zipfile.ZipFile(a.src) as z:
            z.extractall(work / "x")
        apps = list((work / "x/Payload").glob("*.app"))
        if len(apps) != 1:
            fail(f"expected one .app in Payload, found {len(apps)}")
        app = apps[0]
        plugins = sorted((app / "PlugIns").glob("*.appex")) if (app / "PlugIns").is_dir() else []
        if not a.tunnel_profile:
            for p in plugins:
                shutil.rmtree(p)
            plugins = []
        if len(plugins) > 1:
            fail(f"expected one extension, found {len(plugins)}")
        app_id = plistlib.loads((app / "Info.plist").read_bytes())["CFBundleIdentifier"]
        bundles = [(app, True, a.app_profile)] + [(p, False, a.tunnel_profile) for p in plugins]
        team, scoped = None, []
        for path, is_app, ppath in bundles:
            info = plistlib.loads((path / "Info.plist").read_bytes())
            bid, group = info["CFBundleIdentifier"], info.get("TetherAppGroup")
            if not group:
                fail(f"{path.name}: no TetherAppGroup in Info.plist (build with TETHER_APP_GROUP)")
            prof = read_profile(ppath)
            pe = prof["Entitlements"]
            t = prof["TeamIdentifier"][0]
            if team and t != team:
                fail(f"the two profiles are from different teams ({team}, {t})")
            team = t
            if prof["ExpirationDate"].replace(tzinfo=timezone.utc) <= now:
                fail(f"{ppath} expired {prof['ExpirationDate']}")
            want = {
                "application-identifier": f"{team}.{bid}",
                "com.apple.developer.team-identifier": team,
                "get-task-allow": bool(pe.get("get-task-allow", False)),
                "keychain-access-groups": [f"{team}.{app_id}"],
                "com.apple.security.application-groups": [group],
                NE: ["packet-tunnel-provider"],
            }
            if is_app and WIFI in pe:
                want[WIFI] = True
            problems = allowed(want, pe)
            if problems:
                fail(f"{ppath} for {bid}: " + "; ".join(problems))
            shutil.copyfile(ppath, path / "embedded.mobileprovision")
            shutil.rmtree(path / "_CodeSignature", ignore_errors=True)
            ent = work / f"{bid}.entitlements"
            ent.write_bytes(plistlib.dumps(want))
            scoped.append(("" if is_app else str(path.relative_to(app)), ent))
            devices = prof.get("ProvisionedDevices")
            print(f"{bid}: {prof['Name']}, expires {prof['ExpirationDate']:%Y-%m-%d}, "
                  f"{len(devices) if devices else 'all'} device(s)")
        cmd = [rcodesign, "sign", "--team-name", team]
        if a.p12:
            pw = work / "p12pass"
            pw.write_text(os.environ.get("SIGN_P12_PASSWORD", ""))
            cmd += ["--p12-file", a.p12, "--p12-password-file", str(pw)]
        else:
            cmd += ["--pem-file", a.pem, "--pem-file", a.key]
        for rel, ent in scoped:
            cmd += ["--entitlements-xml-file", f"{rel}:{ent}" if rel else str(ent)]
        cmd.append(str(app))
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode != 0:
            fail(f"rcodesign failed:\n{(r.stderr or r.stdout)[-2000:]}")
        out = work / "out.ipa"
        if subprocess.run(["zip", "-qry", str(out), "Payload"], cwd=work / "x").returncode != 0:
            fail("zip failed")
        Path(a.dst).parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(out), a.dst)
    print(a.dst)


if __name__ == "__main__":
    main()
