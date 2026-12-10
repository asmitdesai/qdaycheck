"""Build the paper's figures and number macros from aggregate.py's features.csv.

    python measure/figures.py analysis/features.csv -o paper/generated

Writes:
  numbers.tex         \\newcommand macros for every number quoted in the paper text
  fig-timeline.pdf    SSH and TLS default posture per distro release over time
  fig-hardening.pdf   what each hardening guide does to the negotiated SSH key exchange

Needs matplotlib (not a runtime dependency of qdaycheck itself).
"""

from __future__ import annotations

import argparse
import csv
import re
import os
from collections import Counter

# Reference palette (dataviz skill, light mode). Gray is a "no PQ" state, not a series,
# and every state also has its own marker shape so colour is never the only cue.
C_PQ = "#257de0"  # blue: post-quantum by default
C_OFF = "#f47230"  # orange: capable but switched off
C_NO = "#b0b0b0"  # gray: software cannot do PQ
TEXT = "#333333"
GRID = "#e6e6e6"


def b(v):
    return {"True": True, "False": False}.get(v)


def load(path):
    with open(path, newline="") as fh:
        return list(csv.DictReader(fh))


def ym(s):
    try:
        y, m = s.split("-")[:2]
        return int(y) + (int(m) - 1) / 12
    except (ValueError, AttributeError):
        return None


def ssh_state(x):
    # "pq": sshd offers a PQ exchange, so any client that prefers PQ (every OpenSSH >= 9.0)
    # negotiates it. Preference order only matters for older clients and is reported separately.
    if b(x.get("o_sshd_pq")):
        return "pq"
    if b(x.get("o_ssh_pq_capable")):
        return "off"
    if x.get("o_openssh"):
        return "no"
    return None


def tls_state(x):
    if b(x.get("o_tls_negotiated_pq")):
        return "pq"
    if b(x.get("o_tls_mlkem_capable")):
        return "off"
    if x.get("o_openssl"):
        return "no"
    return None


def _profile_families():
    import yaml

    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "hardening", "profiles.yaml")
    try:
        return {p["id"]: p.get("families") for p in yaml.safe_load(open(path))["profiles"]}
    except OSError:
        return {}


OPTIN = "policy-default-pq"  # the vendors' documented opt-in, measured separately (corpus/optin.yaml)


def hard_rows(rows, applicable_only=True):
    """Hardened runs; by default only where the profile targets the image's OS family."""
    fams = _profile_families()
    out = []
    for x in rows:
        if x.get("kind") != "hardening" or x.get("status") != "ok" or x.get("profile") == OPTIN:
            continue
        f = fams.get(x.get("profile"))
        if applicable_only and f and x.get("family") not in f:
            continue
        out.append(x)
    return out


def os_rows(rows, variant="current", platform="linux/amd64"):
    return [
        x
        for x in rows
        if x.get("variant") == variant
        and (x.get("platform") or "linux/amd64") == platform
        and x.get("status") == "ok"
        and (x.get("kind") or "os") == "os"
    ]


HELD_OUT = {"ssg-fips", "ssg-cis-ubuntu2204", "ssg-cis-ubuntu2404", "ssg-cis-debian13", "ssg-stig-ordered",
            "konstruktoid", "devsec-chef"}

QUESTIONS = {
    "Sshd": ("b_sshd_pq", "o_sshd_pq"),
    "SshdFirst": ("b_sshd_pq_first", "o_sshd_pq_first"),
    "Tls": ("b_tls_pq_first", "o_tls_negotiated_pq"),
}


def eval_rows(ok):
    return [x for x in ok if (x.get("kind") or "os") in ("os", "hardening") and b(x.get("b_ok"))
            and x.get("profile") != "policy-default-pq"
            and (x.get("platform") or "linux/amd64") == "linux/amd64"]


def _ver(v):
    m = re.match(r"(\d+)\.(\d+)", v or "")
    return (int(m.group(1)), int(m.group(2))) if m else None


def tool_verdict(x, key):
    """The static scanner's verdict. Where it found no OpenSSH/OpenSSL it reports none of the PQ
    findings, which is a 'no' verdict; we score it as such instead of as an abstention."""
    col = {"Sshd": "s_sshd_pq", "SshdFirst": "s_sshd_pq_first", "Tls": "s_tls_pq_first"}[key]
    v = b(x.get(col))
    if v is None and x.get("status") == "ok":
        return False
    return v


def version_verdict(x, key):
    """Version-only baseline from the statically detected versions: sshd offers PQ iff OpenSSH >= 8.9
    (8.5-8.8 support sntrup761 but do not offer it) and prefers it iff >= 9.0; TLS iff OpenSSL >= 3.5."""
    if key == "Tls":
        v = _ver(x.get("s_openssl")) if x.get("s_openssl_flavor") in ("openssl", None, "") else None
        return bool(v and v >= (3, 5))
    v = _ver(x.get("s_openssh"))
    return bool(v and v >= ((8, 9) if key == "Sshd" else (9, 0)))



def numbers(all_rows) -> dict[str, object]:
    n: dict[str, object] = {}
    # main dataset: amd64 containers + macOS live; arm64 and cloud VM images are robustness checks
    rows = [
        x
        for x in all_rows
        if (x.get("platform") or "linux/amd64") in ("linux/amd64", "darwin/arm64")
        and x.get("kind") not in ("cloud", "cloud-boot")
    ]
    cur = os_rows(rows)
    base = os_rows(rows, "base")
    apps = [x for x in rows if x.get("kind") == "app" and x.get("status") == "ok"]
    hard = hard_rows(rows)
    ok = [x for x in rows if x.get("status") == "ok"]
    n["Runs"] = len(rows)
    n["RunsOK"] = len(ok)
    n["Images"] = len({x["id"] for x in rows if (x.get("kind") or "os") == "os" and x.get("variant") != "live"})
    n["Distros"] = len({x["distro"] for x in cur})
    n["ImagesOK"] = len(cur)  # images with a completed current-variant run
    yrs = [x["released"][:4] for x in cur if (x.get("released") or "")[:4].isdigit()]
    n["FirstYear"], n["LastYear"] = (min(yrs), max(yrs)) if yrs else ("?", "?")

    ss = Counter(ssh_state(x) for x in cur)
    ts = Counter(tls_state(x) for x in cur)
    n["SshCapable"] = ss["pq"] + ss["off"]
    n["SshPQ"] = ss["pq"]
    n["SshOff"] = ss["off"]
    n["TlsCapable"] = ts["pq"] + ts["off"]
    n["TlsPQ"] = ts["pq"]
    n["TlsOff"] = ts["off"]
    # root cause as attributed by aggregate.py from the file that sets the effective list
    offx = [x for x in cur if ssh_state(x) == "off"]
    n["SshOffPolicy"] = sum(1 for x in offx if (x.get("ssh_off_cause") or "").startswith("crypto-policy"))
    n["SshOffBuild"] = sum(1 for x in offx if "build default" in (x.get("ssh_off_cause") or ""))
    capx = [x for x in cur if ssh_state(x) in ("pq", "off")]
    n["SshPrefers"] = sum(1 for x in capx if b(x.get("o_sshd_pq_first")))
    n["SshOfferedLate"] = sum(1 for x in capx if b(x.get("o_sshd_pq")) and not b(x.get("o_sshd_pq_first")))
    neg = [x for x in capx if x.get("o_ssh_negotiated")]
    n["SshNegPQ"] = sum(1 for x in neg if (x.get("o_ssh_negotiated") or "").startswith(("mlkem", "sntrup")))
    n["SshNegTotal"] = len(neg)

    def ver(v):
        m = re.match(r"(\d+)\.(\d+)", v or "")
        return (int(m.group(1)), int(m.group(2))) if m else (0, 0)

    # FIPS 203 (Aug 2024) / OpenSSH 9.9 (Sep 2024): before it, only sntrup761 existed and leaving it
    # out was a defensible compliance stance; after it, an approved hybrid is available.
    n["SshOffMlkem"] = sum(1 for x in offx if ver(x.get("o_openssh")) >= (9, 9))
    n["SshOffSntrupOnly"] = n["SshOff"] - n["SshOffMlkem"]
    n["SshOffMlkemPolicy"] = sum(
        1 for x in offx if ver(x.get("o_openssh")) >= (9, 9) and (x.get("ssh_off_cause") or "").startswith("crypto-policy")
    )
    pol = [x for x in offx if (x.get("ssh_off_cause") or "").startswith("crypto-policy")]
    # policy cases on OpenSSH 8.5-8.8, whose upstream default would not offer PQ either
    n["SshOffPolicyUpstreamNoOffer"] = sum(1 for x in pol if ver(x.get("o_openssh")) < (8, 9))
    n["SshOffPolicyDeparts"] = n["SshOffPolicy"] - n["SshOffPolicyUpstreamNoOffer"]
    n["SshOffPolicyPreMlkem"] = n["SshOffPolicyDeparts"] - n["SshOffMlkemPolicy"]
    n["SshOffMlkemNotFedora"] = sum(1 for x in offx if ver(x.get("o_openssh")) >= (9, 9) and x.get("distro") != "fedora")
    n["TlsOffPolicy"] = sum(1 for x in cur if (x.get("tls_off_cause") or "").startswith("crypto-policy"))

    def agree(a, bk, pool):
        p = [(b(x.get(a)), b(x.get(bk))) for x in pool]
        p = [(u, v) for u, v in p if u is not None and v is not None]
        return sum(u == v for u, v in p), len(p)

    # one evaluation set for every accuracy number: distribution + hardening runs (amd64) on which
    # pqc-readiness also ran; each question is scored on the runs where the oracle answered it
    ev = eval_rows(ok)
    n["EvalRuns"] = len(ev)
    a, t = agree("o_sshd_pq", "w_ssh_pq", ev)
    n["AccWireAgree"], n["AccWireTotal"] = a, t
    fams = _profile_families()
    evh = [x for x in ev if x.get("kind") == "hardening"]
    n["EvalOs"] = len(ev) - len(evh)
    n["EvalHard"] = len(evh)
    n["EvalHardCross"] = sum(1 for x in evh if fams.get(x.get("profile")) and x.get("family") not in fams[x.get("profile")])
    # held out: hardening profiles added after the last scanner change (commit 89d9073 vs aa77a60)
    held = [x for x in evh if x.get("profile") in HELD_OUT]
    n["HeldRuns"] = len(held)
    for key in ("Sshd", "Tls"):
        t = [x for x in held if b(x.get(QUESTIONS[key][1])) is not None]
        n[f"Held{key}Total"] = len(t)
        n[f"Held{key}Agree"] = sum(tool_verdict(x, key) == b(x.get(QUESTIONS[key][1])) for x in t)
    h2h = ev
    n["PqrRuns"] = len(h2h)
    bv = sorted({x.get("b_version") for x in h2h if x.get("b_version")})
    n["PqrVersion"] = (bv[0].split(",")[0].split(" v")[-1] if bv else "?")
    for key, (bk, ok_) in QUESTIONS.items():
        truth = [x for x in h2h if b(x.get(ok_)) is not None]
        n[f"Pqr{key}Truth"] = len(truth)
        for who, fn in (("Base", lambda x, c=bk: b(x.get(c))), ("Tool", lambda x, k=key: tool_verdict(x, k)),
                        ("Ver", lambda x, k=key: version_verdict(x, k))):
            ans = [x for x in truth if fn(x) is not None]
            n[f"Pqr{key}{who}Answered"] = len(ans)
            n[f"Pqr{key}{who}Agree"] = sum(fn(x) == b(x.get(ok_)) for x in ans)
        # the subset where a version check is not enough: software capable, configuration says no
        cbo = [x for x in truth if version_verdict(x, key) and not b(x.get(ok_))]
        n[f"Cbo{key}Runs"] = len(cbo)
        for who, fn in (("Base", lambda x, c=bk: b(x.get(c))), ("Tool", lambda x, k=key: tool_verdict(x, k))):
            n[f"Cbo{key}{who}Agree"] = sum(fn(x) is False for x in cbo)
            n[f"Cbo{key}{who}Missing"] = sum(fn(x) is None for x in cbo)
    n["AccSshdAgree"], n["AccSshdTotal"] = n["PqrSshdToolAgree"], n["PqrSshdTruth"]
    n["AccSshdPct"] = round(100 * n["AccSshdAgree"] / n["AccSshdTotal"]) if n["AccSshdTotal"] else 0
    n["AccTlsAgree"], n["AccTlsTotal"] = n["PqrTlsToolAgree"], n["PqrTlsTruth"]
    n["AccTlsPct"] = round(100 * n["AccTlsAgree"] / n["AccTlsTotal"]) if n["AccTlsTotal"] else 0
    n["ToolTlsNoLib"] = sum(1 for x in ev if b(x.get("o_tls_negotiated_pq")) is not None and b(x.get("s_tls_pq_first")) is None)
    n["PqrSshdBaseMissing"] = n["PqrSshdTruth"] - n["PqrSshdBaseAnswered"]
    n["PqrDenylistMissed"] = sum(
        1 for x in h2h if x.get("profile") == "cis-denylist" and b(x.get("o_sshd_pq")) is not None and b(x.get("b_sshd_pq")) is None
    )

    # arm64 robustness check: same image and variant on linux/arm64
    keys = ("o_sshd_pq", "o_sshd_pq_first", "o_ssh_negotiated", "o_tls_negotiated", "o_keygen_default")
    amd = {(x["id"], x["variant"]): x for x in ok if (x.get("kind") or "os") == "os"}
    arm = [
        x
        for x in all_rows
        if x.get("platform") == "linux/arm64" and x.get("status") == "ok" and (x.get("kind") or "os") == "os"
    ]
    pairs = [(x, amd[(x["id"], x["variant"])]) for x in arm if (x["id"], x["variant"]) in amd]
    n["ArmRuns"] = len([x for x in all_rows if x.get("platform") == "linux/arm64" and (x.get("kind") or "os") == "os"])
    n["ArmOK"] = len(arm)
    n["ArmPairs"] = len(pairs)
    n["ArmSame"] = sum(all(u.get(k) == v.get(k) for k in keys) for u, v in pairs)
    n["ArmVersionDiff"] = sum(
        (u.get("o_openssl"), u.get("o_openssh")) != (v.get("o_openssl"), v.get("o_openssh")) for u, v in pairs
    )

    # cloud VM images versus the container image of the same release
    cl = [x for x in all_rows if x.get("kind") == "cloud" and x.get("status") == "ok"]
    cur_by = {x["id"]: x for x in cur}
    cpairs = [(x, cur_by.get(x.get("container_id"))) for x in cl]
    cpairs = [(u, v) for u, v in cpairs if v]
    n["CloudImages"] = len([x for x in all_rows if x.get("kind") == "cloud"])
    n["CloudOK"] = len(cl)
    n["CloudPairs"] = len(cpairs)
    # cloud images are measured statically (they boot as VMs, not containers), so compare the
    # static verdicts, which matched the oracle on every container run
    n["CloudSameSsh"] = sum(
        (b(u.get("s_sshd_pq")), b(u.get("s_sshd_pq_first"))) == (b(v.get("s_sshd_pq")), b(v.get("s_sshd_pq_first")))
        for u, v in cpairs
    )
    n["CloudSameTls"] = sum(b(u.get("s_tls_pq_first")) == b(v.get("s_tls_pq_first")) for u, v in cpairs)
    # booted cloud images (first boot under KVM, cloud-init) against the container of the same release
    boot = [x for x in all_rows if x.get("kind") == "cloud-boot"]
    bpairs = [(u, amd[(u["container_id"], "current")]) for u in boot
              if u.get("status") == "ok" and (u.get("container_id"), "current") in amd]
    n["BootImages"] = len(boot)
    n["BootOK"] = sum(1 for x in boot if x.get("status") == "ok")
    n["BootPairs"] = len(bpairs)
    n["BootSameOffer"] = sum(b(u.get("o_sshd_pq")) == b(v.get("o_sshd_pq")) and
                             b(u.get("o_sshd_pq_first")) == b(v.get("o_sshd_pq_first")) for u, v in bpairs)
    n["BootSameSshNeg"] = sum((u.get("o_ssh_negotiated") or "").split("@")[0] == (v.get("o_ssh_negotiated") or "").split("@")[0]
                              for u, v in bpairs)
    n["BootSameTls"] = sum((u.get("o_tls_negotiated") or "") == (v.get("o_tls_negotiated") or "") for u, v in bpairs)
    n["BootWireAgree"] = sum(b(u.get("w_ssh_pq")) == b(u.get("o_sshd_pq")) for u, _ in bpairs)
    # the vendors' documented opt-in (DEFAULT:PQ) on EL9 and AL2023
    opt = [x for x in all_rows if x.get("profile") == OPTIN and x.get("status") == "ok"]
    n["OptinRuns"] = len(opt)
    n["OptinFull"] = sum(1 for x in opt if (x.get("o_ssh_negotiated") or "").startswith("mlkem")
                         and b(x.get("o_tls_negotiated_pq")) and x.get("cl_pkgmgr") == "pq")
    n["OptinStatic"] = sum(1 for x in opt if b(x.get("s_sshd_pq")) and b(x.get("s_tls_pq_first")))

    client_numbers(rows, n)
    n["BaseImages"] = len(base)
    n["BaseWithSshd"] = sum(1 for x in base if x.get("s_openssh"))
    n["BaseWithLibcrypto"] = sum(1 for x in base if x.get("s_openssl"))

    n["Apps"] = len(apps)
    n["AppsAnyPQ"] = sum(1 for x in apps if b(x.get("t_any_pq_default")))
    n["AppsAllPQ"] = sum(1 for x in apps if b(x.get("t_all_known_pq_default")))
    n["AppsGo"] = sum(1 for x in apps if (x.get("t_go_binaries") or "0") not in ("", "0"))
    n["AppsGoOff"] = sum(1 for x in apps if (x.get("t_go_godebug_off") or "0") not in ("", "0"))

    n["HardRunsAll"] = len(hard_rows(rows, applicable_only=False))
    n["HardRuns"] = len(hard)
    n["HardFailed"] = sum(1 for x in rows if x.get("kind") == "hardening" and x.get("status") != "ok")
    base_neg = {
        (x["distro"], x["release"]): (x.get("o_ssh_negotiated") or "")
        for x in cur
    }

    def is_pq(k):
        return k.startswith(("mlkem", "sntrup"))

    # same metric as RQ2: does sshd offer a PQ exchange (before and after hardening)
    base_off = {(x["distro"], x["release"]): b(x.get("o_sshd_pq")) for x in cur}
    pqbase = [x for x in hard if base_off.get((x["distro"], x["release"]))]
    lost = [x for x in pqbase if not b(x.get("o_sshd_pq"))]
    n["HardPQBase"] = len(pqbase)
    n["HardNoBase"] = len(hard) - len(pqbase)
    n["HardGained"] = sum(1 for x in hard if not base_off.get((x["distro"], x["release"])) and b(x.get("o_sshd_pq")))
    n["HardLost"] = len(lost)
    n["HardLostPct"] = round(100 * len(lost) / len(pqbase)) if pqbase else 0
    # default-client view: sshd still offers PQ but the distro's own client does not use it
    n["HardLostClientOnly"] = sum(1 for x in pqbase if b(x.get("o_sshd_pq")) and not is_pq(x.get("o_ssh_negotiated") or ""))
    n["HardLostNeg"] = sum(1 for x in pqbase if not is_pq(x.get("o_ssh_negotiated") or ""))
    n["HardProfiles"] = len({x.get("profile") for x in hard})
    n["HardBroken"] = sum(1 for x in hard if not x.get("o_ssh_negotiated"))
    byp = {}
    for x in hard:
        byp.setdefault(x["profile"], []).append(bool(b(x.get("o_sshd_pq"))))
    n["HardProfilesNoPQ"] = sum(1 for v in byp.values() if not any(v))
    n["HardProfilesKeepAll"] = sum(1 for v in byp.values() if all(v))

    kg = Counter(x.get("o_keygen_default") for x in cur if x.get("o_keygen_default"))
    n["KeygenRsa"] = kg.get("ssh-rsa", 0)
    n["KeygenEd"] = kg.get("ssh-ed25519", 0)
    n["KeygenTotal"] = sum(kg.values())
    kgm = [x for x in cur if x.get("o_keygen_default") and _ver(x.get("o_openssh")) and _ver(x.get("o_openssh")) >= (9, 5)]
    n["KeygenModern"] = len(kgm)
    n["KeygenModernRsa"] = sum(1 for x in kgm if x.get("o_keygen_default") == "ssh-rsa")
    ga = os_rows(rows, "ga")
    n["GaRuns"] = len(ga)
    n["GaDistros"] = len({x["distro"] for x in ga})
    # SSH banners as an Internet scan sees them: does the banner determine PQ?
    bn = [
        x for x in rows
        if x.get("variant") in ("current", "ga") and x.get("status") == "ok"
        and (x.get("kind") or "os") == "os" and x.get("w_ssh_banner")
    ]
    rel_by, pq_by = {}, {}
    for x in bn:
        rel_by.setdefault(x["w_ssh_banner"], set()).add((x["distro"], x["release"]))
        pq_by.setdefault(x["w_ssh_banner"], set()).add(x.get("w_ssh_pq_first"))
    n["BannerRuns"] = len(bn)
    n["Banners"] = len(rel_by)
    n["BannersUnique"] = sum(1 for v in rel_by.values() if len(v) == 1)
    n["BannersMixed"] = sum(1 for v in pq_by.values() if len(v) > 1)
    sk = [x for x in cur if x.get("sk_algs")]
    n["SignImages"] = len(sk)
    n["SignRsaOnly"] = sum(1 for x in sk if b(x.get("sk_all_rsa")))
    n["SignPQ"] = sum(1 for x in sk if b(x.get("sk_any_pq")))
    other = [x for x in sk if not b(x.get("sk_all_rsa")) and not b(x.get("sk_any_pq"))]
    n["SignOtherArch"] = sum(1 for x in other if x.get("distro") == "arch")
    n["SignOtherEd"] = sum(1 for x in other if x.get("distro") != "arch" and "eddsa" in (x.get("sk_algs") or ""))
    n["SignOtherDsa"] = sum(1 for x in other if x.get("distro") != "arch" and "eddsa" not in (x.get("sk_algs") or ""))
    return n


def write_numbers(n, path):
    with open(path, "w") as fh:
        fh.write("% generated by measure/figures.py; do not edit\n")
        for k, v in n.items():
            fh.write(f"\\newcommand{{\\n{k}}}{{{v}\\xspace}}\n")


STYLE = {
    "pq": dict(color=C_PQ, marker="o", label="PQ by default"),
    "off": dict(color=C_OFF, marker="D", label="capable, but off"),
    "no": dict(color=C_NO, marker="x", label="not capable"),
}


def fig_timeline(rows, path):
    import matplotlib

    matplotlib.use("Agg")
    matplotlib.rcParams["pdf.fonttype"] = 42  # TrueType, not Type 3 (submission checkers flag Type 3)
    matplotlib.rcParams["font.family"] = ["Liberation Sans", "DejaVu Sans"]
    import matplotlib.pyplot as plt

    cur = [x for x in os_rows(rows) if ym(x.get("released"))]
    distros = sorted({x["distro"] for x in cur}, key=lambda d: min(ym(x["released"]) for x in cur if x["distro"] == d))
    yi = {d: i for i, d in enumerate(distros)}
    fig, axes = plt.subplots(1, 2, figsize=(7.0, 0.16 * len(distros) + 1.0), sharey=True)
    for ax, (title, fn) in zip(axes, (("SSH (sshd offers PQ KEX)", ssh_state), ("TLS (default endpoints negotiate ML-KEM)", tls_state))):
        for st, sty in STYLE.items():
            pts = [(ym(x["released"]), yi[x["distro"]]) for x in cur if fn(x) == st]
            if pts:
                xs, ys = zip(*pts)
                ax.scatter(xs, ys, s=18 if sty["marker"] != "x" else 14, linewidths=1.0 if sty["marker"] == "x" else 0.6,
                           edgecolors="white" if sty["marker"] != "x" else None, zorder=3, **sty)
        ax.set_title(title, fontsize=8, color=TEXT, loc="left")
        for yr, _lab in ((2022.25, "OpenSSH 9.0"), (2025.25, "OpenSSL 3.5 / OpenSSH 10.0")):
            if title.startswith("SSH") or yr > 2025:
                ax.axvline(yr, color="#888888", lw=0.6, ls=(0, (2, 2)), zorder=1)
        ax.grid(axis="x", color=GRID, lw=0.5)
        ax.set_axisbelow(True)
        ax.tick_params(labelsize=7, colors=TEXT, length=2)
        for s in ("top", "right"):
            ax.spines[s].set_visible(False)
        ax.set_xlabel("release date", fontsize=7, color=TEXT)
    axes[0].set_yticks(range(len(distros)), distros)
    axes[0].invert_yaxis()
    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="lower center", ncol=3, fontsize=7, frameon=False, bbox_to_anchor=(0.5, -0.01))
    fig.tight_layout(rect=(0, 0.05, 1, 1))
    fig.savefig(path)
    plt.close(fig)


# Short codes for the hardening heatmap; same order and codes as Table 11 (Appendix C).
PROFILE_CODES = {
    "stig-ubuntu2404": "STIG", "cis-allowlist": "CIS-A", "cis-denylist": "CIS-D",
    "mozilla-modern": "MOZ", "devsec-ansible": "DS-ANS", "ssh-audit-ubuntu2404": "SSHA",
    "ssg-fips": "CaC-FIPS", "ssg-cis-ubuntu2204": "CaC-22", "ssg-cis-ubuntu2404": "CaC-24/D12",
    "ssg-cis-debian13": "CaC-D13", "ssg-stig-ordered": "CaC-STIG", "devsec-chef": "DS-CHEF",
    "konstruktoid": "KONST", "policy-future": "CP-FUT", "policy-fips": "CP-FIPS",
}


def fig_hardening(rows, path):
    import matplotlib

    matplotlib.use("Agg")
    matplotlib.rcParams["pdf.fonttype"] = 42  # TrueType, not Type 3 (submission checkers flag Type 3)
    matplotlib.rcParams["font.family"] = ["Liberation Sans", "DejaVu Sans"]
    import matplotlib.pyplot as plt

    cur = {(x["distro"], x["release"]): x for x in os_rows(rows)}
    hard = hard_rows(rows)
    if not hard:
        return
    targets = sorted({(x["distro"], x["release"]) for x in hard})
    present = {x["profile"] for x in hard}
    profiles = [p for p in PROFILE_CODES if p in present] + sorted(present - set(PROFILE_CODES))
    cols = ["default"] + [PROFILE_CODES.get(p, p) for p in profiles]

    def st(neg):
        neg = neg or ""
        if neg.startswith("mlkem"):
            return "mlkem"
        if neg.startswith("sntrup"):
            return "sntrup"
        return "classical" if neg else None

    cell = {
        "mlkem": (C_PQ, "ML-KEM"),
        "sntrup": ("#84b9f3", "sntrup"),
        "classical": (C_OFF, "classical"),
        "fail": ("#555555", "no sshd"),
        "client": (C_OFF, "classical*"),
    }
    fig, ax = plt.subplots(figsize=(7.0, 0.30 * len(targets) + 0.9))
    for i, t in enumerate(targets):
        vals = [st((cur.get(t) or {}).get("o_ssh_negotiated"))]
        for p in profiles:
            m = [x for x in hard if (x["distro"], x["release"]) == t and x["profile"] == p]
            if not m:
                vals.append(None)
                continue
            v = st(m[0].get("o_ssh_negotiated")) or "fail"
            if v == "classical" and b(m[0].get("o_sshd_pq")):
                v = "client"  # sshd still offers PQ; the distro's own client does not use it
            vals.append(v)
        for j, v in enumerate(vals):
            if v is None:
                ax.text(j, i, "n/a", ha="center", va="center", fontsize=6.5, color="#999999")
                continue
            c, lab = cell[v]
            ax.add_patch(plt.Rectangle((j - 0.48, i - 0.45), 0.96, 0.9, color=c, lw=0))
            ax.text(j, i, lab, ha="center", va="center", fontsize=6.2 if len(lab) < 9 else 5.6,
                    color="white" if v != "sntrup" else TEXT)
    ax.set_xlim(-0.5, len(cols) - 0.5)
    ax.set_ylim(len(targets) - 0.5, -0.5)
    ax.set_xticks(range(len(cols)), cols, rotation=40, ha="right", rotation_mode="anchor", fontsize=8, color=TEXT)
    ax.set_yticks(range(len(targets)), [f"{d} {r}" for d, r in targets], fontsize=8, color=TEXT)
    ax.tick_params(length=0)
    for s in ax.spines.values():
        s.set_visible(False)
    ax.set_title("SSH key exchange negotiated by the distro's default client", fontsize=9, color=TEXT, loc="left")
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


UPSTREAM = (("ssh_pq", "2022-04"), ("ssh_mlkem", "2025-04"), ("tls_mlkem", "2025-04"))
NAMES = {
    "ubuntu": "Ubuntu", "debian": "Debian", "fedora": "Fedora", "alpine": "Alpine",
    "rhel-ubi": "RHEL (UBI)", "almalinux": "AlmaLinux", "rocky": "Rocky", "oraclelinux": "Oracle Linux",
    "centos-stream": "CentOS Stream", "amazonlinux": "Amazon Linux", "azurelinux": "Azure Linux",
    "opensuse-leap": "openSUSE Leap", "sle-bci": "SLE (BCI)", "photon": "Photon",
}


def _months(a, b):
    ya, ma = (int(x) for x in a.split("-")[:2])
    yb, mb = (int(x) for x in b.split("-")[:2])
    return (yb - ya) * 12 + (mb - ma)


def write_delay_table(rows, path):
    """Months from an upstream default to the first release that has it.
    Release-day (ga) rows where measured, else today's packages (marked)."""
    tests = {
        "ssh_pq": lambda x: b(x.get("o_sshd_pq")) is True,
        "ssh_mlkem": lambda x: (x.get("o_ssh_negotiated") or "").startswith("mlkem"),
        "tls_mlkem": lambda x: b(x.get("o_tls_negotiated_pq")) is True,
    }
    lines = []
    for d, name in NAMES.items():
        best = []
        for variant in ("ga", "current"):
            rel = [
                x for x in os_rows(rows, variant)
                if x["distro"] == d and (x.get("released") or "")[:4].isdigit()
            ]
            if rel:
                best = sorted(rel, key=lambda x: x["released"])
                used = variant
                break
        if not best:
            continue
        cells = []
        for key, up in UPSTREAM:
            first = next((x for x in best if tests[key](x)), None)
            if first is None:
                cells.append("--")
            else:
                m = _months(up, first["released"])
                # a release older than the upstream default can only have it through an update; so can a
                # release whose only PQ exchange is ML-KEM but which predates the ML-KEM default
                kex = first.get("o_sshd_first_kex") or first.get("o_ssh_negotiated") or ""
                if key == "ssh_pq" and kex.startswith("mlkem") and _months(UPSTREAM[1][1], first["released"]) < 0:
                    m = -1
                cells.append(str(m) if m >= 0 else "upd.")
        mark = "" if used == "ga" else "$^\\dagger$"
        lines.append(f"{name}{mark} & " + " & ".join(cells) + " \\\\")
    with open(path, "w") as fh:
        fh.write(
            "% generated by measure/figures.py; do not edit\n"
            "\\begin{tabular}{lrrr}\n\\toprule\n"
            "distribution & PQ in SSH & ML-KEM in SSH & ML-KEM in TLS \\\\\n\\midrule\n"
            + "\n".join(lines)
            + "\n\\bottomrule\n\\end{tabular}\n"
        )


def _tt(v):
    return "\\texttt{" + v.replace("_", "\\_") + "}" if v else "--"


SHORT = {
    "mlkem768x25519-sha256": "mlkem768x25519", "sntrup761x25519-sha512@openssh.com": "sntrup761x25519",
    "sntrup761x25519-sha512": "sntrup761x25519", "curve25519-sha256": "curve25519",
    "curve25519-sha256@libssh.org": "curve25519", "mlkem1024nistp384-sha384": "mlkem1024nistp384",
    "ecdh-sha2-nistp256": "ecdh-p256",
}


def write_latest_table(rows, path):
    """Newest measured release of each distribution, today's packages."""
    cur = [x for x in os_rows(rows) if (x.get("released") or "")[:4].isdigit()]
    latest = {}
    for x in sorted(cur, key=lambda x: x["released"]):
        latest[x["distro"]] = x
    lines = []
    for d, name in NAMES.items():
        x = latest.get(d)
        if not x:
            continue
        neg = x.get("o_ssh_negotiated") or ""
        lines.append(
            f"{name} {x['release']} & {x.get('o_openssh') or '--'} & {x.get('o_openssl') or '--'} & "
            f"{(x.get('o_crypto_policy') or '--').split(':')[0]} & {_tt(SHORT.get(neg, neg))} & "
            f"{_tt(x.get('o_tls_negotiated') or '')} \\\\"
        )
    with open(path, "w") as fh:
        fh.write(
            "% generated by measure/figures.py; do not edit\n"
            "\\begin{tabular}{lllll l}\n\\toprule\n"
            "release & OpenSSH & OpenSSL & policy & SSH negotiated & TLS negotiated \\\\\n\\midrule\n"
            + "\n".join(lines)
            + "\n\\bottomrule\n\\end{tabular}\n"
        )


CLIENTS = ("openssl", "curl", "wget", "python3", "git")
PKGMGRS = ("apt", "dnf", "yum", "tdnf", "zypper", "apk", "pacman")
CL_MARK = {"pq": "PQ", "pq-hrr": "PQ$^\\ast$", "classical": "cl.", None: "--", "": "--"}


def client_rows(rows):
    return [x for x in os_rows(rows) if any(x.get(f"cl_{c}") for c in CLIENTS + PKGMGRS)]


def client_numbers(rows, n):
    cr = client_rows(rows)
    n["ClImages"] = len(cr)
    pm = [x for x in cr if x.get("cl_pkgmgr")]
    n["ClPkgTotal"] = len(pm)
    n["ClPkgPQ"] = sum(1 for x in pm if (x.get("cl_pkgmgr") or "").startswith("pq"))
    # images whose default TLS clients disagree: at least one offers PQ, another does not
    def states(x):
        return {x.get(f"cl_{c}") for c in CLIENTS + PKGMGRS if x.get(f"cl_{c}")}
    n["ClMixed"] = sum(1 for x in cr if {"classical"} & states(x) and states(x) & {"pq", "pq-hrr"})
    n["ClAllPQ"] = sum(1 for x in cr if states(x) and states(x) <= {"pq", "pq-hrr"})
    n["ClNonePQ"] = sum(1 for x in cr if states(x) == {"classical"})
    # TLS-capable images (OpenSSL >= 3.5) whose package manager still offers only classical groups
    cap = [x for x in pm if b(x.get("o_tls_mlkem_capable"))]
    n["ClPkgCapable"] = len(cap)
    n["ClPkgCapableClassical"] = sum(1 for x in cap if x.get("cl_pkgmgr") == "classical")
    agree = [x for x in pm if b(x.get("o_tls_negotiated_pq")) is not None]
    n["ClPkgAgreeTotal"] = len(agree)
    n["ClPkgAgree"] = sum(
        1 for x in agree if (x.get("cl_pkgmgr") or "").startswith("pq") == b(x.get("o_tls_negotiated_pq"))
    )
    n["ClCurlPQ"] = sum(1 for x in cr if (x.get("cl_curl") or "").startswith("pq"))
    n["ClCurlTotal"] = sum(1 for x in cr if x.get("cl_curl"))


def write_clients_table(rows, path):
    cr = [x for x in client_rows(rows) if (x.get("released") or "")[:4].isdigit()]
    latest = {}
    for x in sorted(cr, key=lambda x: x["released"]):
        latest[x["distro"]] = x
    lines = []
    for d, name in NAMES.items():
        x = latest.get(d)
        if not x:
            continue
        pmn = next((c for c in PKGMGRS if x.get(f"cl_{c}")), None)
        # Photon's yum is a front end to tdnf; Azure Linux 3 has only tdnf, which the run did not probe
        label = "tdnf" if (pmn == "yum" and d == "photon") else pmn
        pmv = CL_MARK[x.get(f"cl_{pmn}")] + f" ({label})" if pmn else ("n.p. (tdnf)" if d in ("azurelinux", "photon") else "--")
        cells = [CL_MARK[x.get(f"cl_{c}")] for c in CLIENTS if c != "git"]
        lines.append(f"{name} {x['release']} & {pmv} & " + " & ".join(cells) + " \\\\")
    with open(path, "w") as fh:
        fh.write(
            "% generated by measure/figures.py; do not edit\n"
            "\\begin{tabular}{llcccc}\n\\toprule\n"
            "release & package manager & \\texttt{openssl} & curl & wget & Python \\\\\n\\midrule\n"
            + "\n".join(lines)
            + "\n\\bottomrule\n\\end{tabular}\n"
        )


def write_apps_table(rows, path):
    apps = [x for x in rows if x.get("kind") == "app" and x.get("status") == "ok"]
    cats = {}
    for x in apps:
        c = cats.setdefault(x.get("category") or "other", [0, 0, 0, 0])
        c[0] += 1
        c[1] += b(x.get("t_any_pq_default")) is True
        c[2] += b(x.get("t_all_known_pq_default")) is True
        vs = [v for v in (x.get("t_openssl_versions") or "").split() if v[:1].isdigit()]
        c[3] += bool(vs) and all(tuple(int(p) for p in v.split(".")[:2]) < (3, 5) for v in vs)
    label = {
        "apps": "self-hosted apps", "cloud-native": "cloud-native", "database": "databases",
        "messaging": "messaging", "observability": "observability", "runtime": "language runtimes",
        "security-identity": "security and identity", "web-proxy": "web servers and proxies",
    }
    lines = [
        f"{label.get(k, k)} & {v[0]} & {v[1]} & {v[2]} & {v[3]} \\\\" for k, v in sorted(cats.items())
    ]
    tot = [sum(v[i] for v in cats.values()) for i in range(4)]
    with open(path, "w") as fh:
        fh.write(
            "% generated by measure/figures.py; do not edit\n"
            "\\begin{tabular}{lrrrr}\n\\toprule\n"
            "category & images & any PQ & all PQ & OpenSSL $<$3.5 only \\\\\n\\midrule\n"
            + "\n".join(lines)
            + f"\n\\midrule\ntotal & {tot[0]} & {tot[1]} & {tot[2]} & {tot[3]} \\\\"
            + "\n\\bottomrule\n\\end{tabular}\n"
        )


def write_acc_table(rows, path):
    """Confusion matrix of each file-only method against the oracle on the evaluation set."""
    ok = [x for x in rows if x.get("status") == "ok"]
    ev = eval_rows(ok)
    methods = (
        ("version only", lambda x, k: version_verdict(x, k)),
        ("pqc-readiness", lambda x, k: b(x.get(QUESTIONS[k][0]))),
        ("\\tool", lambda x, k: tool_verdict(x, k)),
    )
    lines = ["\\begin{tabular}{llrrrrrr}", "\\toprule",
             "question & method & TP & FP & FN & TN & none & c.-b.-o. \\\\", "\\midrule"]
    for key, label in (("Sshd", "\\texttt{sshd} offers PQ"), ("Tls", "TLS negotiates ML-KEM")):
        truth = [x for x in ev if b(x.get(QUESTIONS[key][1])) is not None]
        cbo = [x for x in truth if version_verdict(x, key) and not b(x.get(QUESTIONS[key][1]))]
        for i, (name, f) in enumerate(methods):
            c = Counter()
            for x in truth:
                t, v = b(x.get(QUESTIONS[key][1])), f(x, key)
                c["none" if v is None else {(True, True): "TP", (True, False): "FP",
                                            (False, True): "FN", (False, False): "TN"}[(v, t)]] += 1
            good = sum(f(x, key) is False for x in cbo)
            first = f"\\multirow{{3}}{{*}}{{{label} ($n={len(truth)}$)}}" if i == 0 else ""
            lines.append(f"{first} & {name} & {c['TP']} & {c['FP']} & {c['FN']} & {c['TN']} & {c['none']} & {good}/{len(cbo)} \\\\")
        if key == "Sshd":
            lines.append("\\midrule")
    lines += ["\\bottomrule", "\\end{tabular}"]
    with open(path, "w") as fh:
        fh.write("% generated by measure/figures.py; do not edit\n" + "\n".join(lines) + "\n")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("features")
    ap.add_argument("-o", "--outdir", default="paper/generated")
    a = ap.parse_args()
    rows = load(a.features)
    os.makedirs(a.outdir, exist_ok=True)
    n = numbers(rows)
    write_numbers(n, os.path.join(a.outdir, "numbers.tex"))
    fig_timeline(rows, os.path.join(a.outdir, "fig-timeline.pdf"))
    fig_hardening(rows, os.path.join(a.outdir, "fig-hardening.pdf"))
    write_delay_table(rows, os.path.join(a.outdir, "tab-delay.tex"))
    write_latest_table(rows, os.path.join(a.outdir, "tab-latest.tex"))
    write_apps_table(rows, os.path.join(a.outdir, "tab-apps.tex"))
    write_clients_table(rows, os.path.join(a.outdir, "tab-clients.tex"))
    write_acc_table(rows, os.path.join(a.outdir, "tab-acc.tex"))
    for k, v in n.items():
        print(f"{k}={v}")


if __name__ == "__main__":
    main()
