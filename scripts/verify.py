#!/usr/bin/env python3
"""产物校验门禁。语法非法、重复、与上游不一致都会让构建失败。

校验三件事：
1. Surge 产物语法合法、无重复
2. Surge 产物条数与上游去重后逐个文件一致（转换无损）
3. 镜像与上游逐字节一致（兜底副本不能漂移）

自定义规则的校验独立成 check_custom()：custom.yml 只构建 custom/，
产物里没有上游目录，用 --only-custom 跳过上面三项。
另外校验 mihomo 产物的 payload 形态与文件名隐含的 behavior 相符 ——
behavior 配错时 mihomo 只会静默丢表，不报错，事后很难发现。
mrs 产物同时校验存在性与魔数：引用方按 format: mrs 拉到 404 或坏文件时，
mihomo 会整表加载失败。
Surge 侧产物逐行过 surge.line_problem()：类型白名单与 IP-CIDR / IP-CIDR6 的
取值以 surge-cli --check 实测为准（scripts/surgecheck.py 可在装了 Surge 的
Mac 上用真实解析器复核）。自产文件命中即失败。
Egern / Loon / 圈 X / 小火箭产物（clients.py）：每个文件语法合法、无重复、头部规则数与
实际条数一致；并按 Surge 产物重新推算应有的条数与文件，缺文件或条数不符即失败。
这些客户端没有像 Surge 那样用官方解析器实测过，这里只能保证自洽。
镜像里 domain 形态的 yaml 若含 mihomo 不支持的通配（如上游把 DOMAIN-KEYWORD
写成 `*kw*`），或 .list / .conf 里有 Surge 会跳过的行，只告警不拦截：
镜像必须与上游逐字节一致，修不了，但要让人看见。
"""

from __future__ import annotations

import argparse
import os
import re
import sys
import tomllib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import clients
import surge

ROOT = Path(__file__).resolve().parent.parent
WORK = ROOT / ".work"

DOMAIN_RULE = re.compile(
    r"^(DOMAIN|DOMAIN-SUFFIX),[A-Za-z0-9.*_-]+$|^DOMAIN-KEYWORD,[^,\s]+$"
)
IP_RULE = re.compile(r"^(IP-CIDR|IP-CIDR6),[0-9A-Fa-f.:]+/\d{1,3}$")

PAYLOAD_ITEM = re.compile(r"  - '[^']+'")

# mihomo 三种 behavior 各自的 payload 形态。配错 behavior 时 mihomo 会逐行
# 解析失败、静默丢弃整表且不中断加载，所以这里按文件名后缀反查形态是否相符。
PAYLOAD_CLASSICAL = re.compile(r"^[A-Z][A-Z0-9-]*,")  # RULE-TYPE,value
PAYLOAD_IPCIDR = re.compile(r"^[0-9A-Fa-f.:]+/\d{1,3}$")  # 裸 CIDR


def rule_lines(path: Path) -> list[str]:
    return [
        l
        for l in path.read_text(encoding="utf-8").splitlines()
        if l and not l.startswith("#")
    ]


def upstream_count(f: Path, kind: str) -> int:
    """按 build.py 的口径重算上游去重后的条数。"""
    seen = set()
    classical = f.parent.name == "classical"
    for raw in f.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if classical:
            # DOMAIN-REGEX Surge 不支持，build.py 跳过并在文件头注明
            if not line.startswith("DOMAIN-REGEX,"):
                seen.add(line)
            continue
        if kind == "domain":
            key = (
                ("DOMAIN-SUFFIX", line[2:])
                if line.startswith("+.")
                else ("DOMAIN-SUFFIX", line[1:])
                if line.startswith(".")
                else ("DOMAIN", line)
            )
        else:
            key = ("IP", line)
        seen.add(key)
    return len(seen)


def check_client_files(root: Path, label: str) -> tuple[list[str], int]:
    """root 下各客户端目录里的全部产物，逐个校验语法与条数。"""
    errors: list[str] = []
    n = 0
    for client, (ext, _) in clients.CLIENTS.items():
        d = root / client
        if not d.is_dir():
            continue
        for f in sorted(d.rglob(f"*{ext}")):
            n += 1
            errors += [
                f"{label}/{client}/{f.relative_to(d)} {e}"
                for e in clients.check_file(f, client)
            ]
    return errors, n


def check_client_set(
    root: Path, stem: str, rules: list[clients.Rule], label: str, sub: str = ""
) -> list[str]:
    """一个规则集应有的各客户端产物：该有的都在，条数与按源规则推算的一致。

    某客户端一条都转不出来时不该有文件（与 Surge 侧空规则集不发布一致）。
    """
    errors: list[str] = []
    for client, (ext, render) in clients.CLIENTS.items():
        want = render(rules, stem, "")[1]
        f = (
            root / client / sub / f"{stem}{ext}"
            if sub
            else root / client / f"{stem}{ext}"
        )
        shown = f"{label}/{client}/{sub + '/' if sub else ''}{stem}{ext}"
        if not want:
            if f.exists():
                errors.append(f"{shown} 不该存在（该客户端没有可转换的规则）")
            continue
        if not f.is_file():
            errors.append(f"{shown} 缺失")
            continue
        m = re.search(r"^# 规则数: (\d+)$", f.read_text(encoding="utf-8"), re.M)
        if not m or int(m.group(1)) != want:
            got = m.group(1) if m else "无"
            errors.append(f"{shown} 条数与源规则不符：应 {want}，实 {got}")
    return errors


def check_clients_tree(src_dir: Path, root: Path, label: str) -> list[str]:
    """镜像成品（domainset / non_ip / ip 三目录）转出的客户端产物。"""
    errors: list[str] = []
    for sub in ("domainset", "non_ip", "ip"):
        d = src_dir / sub
        if not d.is_dir():
            continue
        for f in sorted(d.glob("*.conf")):
            lines = f.read_text(encoding="utf-8", errors="ignore").splitlines()
            rules = (
                clients.parse_domainset(lines)
                if sub == "domainset"
                else clients.parse_lines(lines)
            )
            errors += check_client_set(root, f.stem, rules, label, sub)
    return errors


def upstream_regex(classical: Path) -> list[str]:
    """classical 源里的 DOMAIN-REGEX 行（Surge 表达不了，Egern 可以），
    口径同 build.py。"""
    out = []
    for raw in classical.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.split("#", 1)[0].strip()
        if line.startswith("DOMAIN-REGEX,"):
            out.append(line)
    return out


def check_custom(dist: Path, require_mrs: bool = False) -> tuple[list[str], int]:
    """自定义规则：Surge 侧是 classical，mihomo 侧是 payload YAML。

    require_mrs 为真时，缺 mrs 算错误。本地开发未必装了 mihomo，默认只在
    mrs 存在时校验它合法；CI 用 --require-mrs 要求必须齐全。
    """
    errors: list[str] = []
    total_rules = 0

    cdir = dist / "custom"
    if not cdir.is_dir():
        return errors, total_rules

    for f in sorted((cdir / "surge").glob("*.conf")):
        lines = rule_lines(f)
        bad = surge.problems(lines)
        if bad:
            errors.append(
                f"custom/surge/{f.name} 有 {len(bad)} 行 Surge 会跳过，例: {bad[0]}"
            )
        if len(set(lines)) != len(lines):
            errors.append(f"custom/surge/{f.name} 有重复行")
        total_rules += len(lines)

    for f in sorted((cdir / "mihomo").glob("*.yaml")):
        lines = rule_lines(f)
        if not lines or lines[0] != "payload:":
            errors.append(f"custom/mihomo/{f.name} 缺少 payload: 头")
            continue
        bad = [l for l in lines[1:] if not PAYLOAD_ITEM.fullmatch(l)]
        if bad:
            errors.append(
                f"custom/mihomo/{f.name} payload 项格式非法 "
                f"{len(bad)} 行，例: {bad[0]!r}"
            )
            continue

        errors += check_behavior(f, lines[1:])

    errors += check_mrs(cdir / "mihomo", require_mrs)

    # Egern / Loon / 圈 X / 小火箭：以 Surge 产物为基准，推算应有的文件与条数
    for f in sorted((cdir / "surge").glob("*.conf")):
        rules = clients.parse_lines(rule_lines(f))
        errors += check_client_set(cdir, f.stem, rules, "custom")
    errs, _ = check_client_files(cdir, "custom")
    errors += errs

    return errors, total_rules


# mrs 的 zstd 帧头。mihomo 写 mrs 时整体走 zstd，magic 在解压后才是 MRS，
# 所以这里只能校验外层 zstd 魔数，内容一致性由 mrs.py 编译期保证。
ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"


def check_mrs(mihomo_dir: Path, require: bool = False) -> list[str]:
    """mrs 产物：存在的必须合法；require 时还必须齐全。

    只有 -domain / -ip 能编译成 mrs（classical 不支持，见 scripts/mrs.py）。
    缺失说明编译那步没跑或悄悄失败了，而引用方按 format: mrs 拉到 404 时
    mihomo 会整表加载失败 —— 所以 CI 里必须拦住。本地没装 mihomo 时 mrs.py
    会跳过生成，这时不该让 verify 失败，故缺失与否由 require 决定。
    """
    errors: list[str] = []
    if not mihomo_dir.is_dir():
        return errors

    for y in sorted(mihomo_dir.glob("*.yaml")):
        stem = y.stem
        if not (stem.endswith("-domain") or stem.endswith("-ip")):
            # classical：不该有 mrs
            if y.with_suffix(".mrs").exists():
                errors.append(
                    f"custom/mihomo/{stem}.mrs 不该存在（classical 无法编译成 mrs）"
                )
            continue

        m = y.with_suffix(".mrs")
        if not m.is_file():
            if require:
                errors.append(f"custom/mihomo/{stem}.mrs 缺失（yaml 有但 mrs 没生成）")
            continue
        if m.stat().st_size == 0:
            errors.append(f"custom/mihomo/{stem}.mrs 为空")
            continue
        if m.read_bytes()[:4] != ZSTD_MAGIC:
            errors.append(f"custom/mihomo/{stem}.mrs 不是合法 mrs（zstd 魔数不符）")

    return errors


def unsupported_domain_items(f: Path) -> list[str]:
    """镜像 yaml 若是 domain 形态，找出 mihomo 会当非法域名丢弃的条目。

    domain behavior 里 `*` 只能占整个标签（`*.a.com`、`a.*`），标签内部的
    `*`（`*kw*`、`foo*.a.com`）mihomo 只打一行 warning 就跳过。classical 与
    ipcidr 形态的文件不在此列。
    """
    items = [
        line.strip()[2:].strip().strip("'\"")
        for line in f.read_text(encoding="utf-8", errors="ignore").splitlines()
        if line.strip().startswith("- ")
    ]
    if not items or any(
        PAYLOAD_CLASSICAL.match(v) or PAYLOAD_IPCIDR.fullmatch(v) for v in items
    ):
        return []
    return [
        v
        for v in items
        if any("*" in label and label != "*" for label in v.lstrip("+.").split("."))
    ]


def check_mihomo_out(
    src_dir: Path, out_dir: Path, exclude: list | None, require_mrs: bool
) -> list[str]:
    """镜像的 mihomo 专用版：文件齐全，未改写的与上游一致，domain 规则集无非法通配。

    改写过的 yaml（build.py 展开了 `*kw*`）删掉了上游 mrs，由 mrs.py 重编。
    """
    errors: list[str] = []
    skip = set(exclude or [])
    label = out_dir.relative_to(out_dir.parent.parent).as_posix()
    for up in sorted(src_dir.rglob("*")):
        rel = up.relative_to(src_dir)
        if not up.is_file() or (skip and rel.parts and rel.parts[0] in skip):
            continue
        f = out_dir / rel
        adapted = (out_dir / rel.with_suffix(".yaml")).is_file() and (
            (out_dir / rel.with_suffix(".yaml")).read_bytes()
            != (src_dir / rel.with_suffix(".yaml")).read_bytes()
        )
        if up.suffix == ".mrs" and adapted:
            if require_mrs and not f.is_file():
                errors.append(f"{label}/{rel} 缺失（改写过的 yaml 须重编 mrs）")
            continue
        if not f.is_file():
            errors.append(f"{label}/{rel} 缺失")
            continue
        if not (up.suffix == ".yaml" and adapted) and f.read_bytes() != up.read_bytes():
            errors.append(f"{label}/{rel} 未改写却与上游不一致")
        if f.suffix == ".yaml" and (bad := unsupported_domain_items(f)):
            errors.append(
                f"{label}/{rel} 有 {len(bad)} 条 mihomo domain 不支持的通配，"
                f"例: {bad[0]!r}"
            )
    return errors


def check_surge_out(src_dir: Path, out_dir: Path, exclude: list | None) -> list[str]:
    """镜像的 Surge 专用版：每个上游 .list 都有、Surge 不会跳过、条数无损。"""
    errors: list[str] = []
    skip = set(exclude or [])
    label = out_dir.relative_to(out_dir.parent.parent).as_posix()
    for up in sorted(src_dir.rglob("*.list")):
        rel = up.relative_to(src_dir)
        if skip and rel.parts and rel.parts[0] in skip:
            continue
        f = out_dir / rel
        if not f.is_file():
            errors.append(f"{label}/{rel} 缺失")
            continue
        lines = rule_lines(f)
        if bad := surge.problems(lines):
            errors.append(f"{label}/{rel} 有 {len(bad)} 行 Surge 会跳过，例: {bad[0]}")
        want = [
            c
            for line in rule_lines(up)
            if (c := surge.to_surge(line.strip())) is not None
        ]
        if lines != want:
            diff = next(
                (
                    f"应为 {w!r}，实为 {g!r}"
                    for w, g in zip(want, lines, strict=False)
                    if w != g
                ),
                f"应 {len(want)} 行，实 {len(lines)} 行",
            )
            errors.append(f"{label}/{rel} 与上游转换结果不符：{diff}")
        if rel.as_posix() == "Custom_Direct.list":
            for suffix, domain in (("Domain", True), ("Classical_IP", False)):
                split = f.with_name(f"{f.stem}_{suffix}.list")
                expected = [
                    line for line in want if line.startswith("DOMAIN") == domain
                ]
                if not split.is_file():
                    errors.append(f"{label}/{split.name} 缺失")
                elif rule_lines(split) != expected:
                    errors.append(f"{label}/{split.name} 与上游分区不符")
    return errors


def check_behavior(f: Path, items: list[str]) -> list[str]:
    """payload 形态必须与文件名隐含的 behavior 一致。

    三份产物文件名相近、内容形态不同，配错 behavior 不会报错只会静默丢表，
    所以在构建期就把形态钉死：-ip 必须是裸 CIDR，-domain 不能带规则类型前缀，
    不带后缀的 classical 必须每行都有前缀。
    """
    values = [i.strip()[3:].strip("'") for i in items]
    if not values:
        return []

    stem = f.stem
    if stem.endswith("-ip"):
        behavior = "ipcidr"
        bad = [v for v in values if not PAYLOAD_IPCIDR.fullmatch(v)]
    elif stem.endswith("-domain"):
        behavior = "domain"
        bad = [v for v in values if PAYLOAD_CLASSICAL.match(v)]
    else:
        behavior = "classical"
        bad = [v for v in values if not PAYLOAD_CLASSICAL.match(v)]

    if bad:
        return [
            f"custom/mihomo/{f.name} 内容形态与 behavior: {behavior} 不符 "
            f"{len(bad)} 项，例: {bad[0]!r}"
        ]

    # 头部的 behavior 标注也要与文件名一致，避免注释与内容脱节
    head = f.read_text(encoding="utf-8")
    marker = f"behavior: {behavior}"
    if marker not in head:
        return [f"custom/mihomo/{f.name} 头部缺少 `{marker}` 标注"]
    return []


def check_surgeset(
    src_dir: Path,
    domainset_dir: Path | None,
    base: Path,
    label: str,
    require_mrs: bool,
) -> tuple[list[str], int, int, int]:
    """surgeset 数据集（上游发 Surge classical 成品）。

    返回 (错误, 规则集数, 规则数, 镜像文件数)。逐个上游 <名字>.txt 核对：
    Surge .conf 语法合法、无重复、条数与上游去重后一致；四个客户端自洽；
    mihomo yaml 的条目数与头部、Surge 侧一致，mrs 存在且魔数合法；
    DOMAIN-SET 镜像与上游逐字节一致。
    """
    errors: list[str] = []
    sets = rules_total = mirrored = 0
    domain_sets: list[str] = []
    ups = sorted(src_dir.glob("*.txt"))
    if not ups:
        return [f"{label}: 上游目录没有任何 .txt"], 0, 0, 0

    for up in ups:
        name = up.stem
        conf = base / "surge" / f"{name}.conf"
        if not conf.is_file():
            errors.append(f"{label}/surge/{name}.conf 缺失")
            continue
        lines = rule_lines(conf)
        sets += 1
        rules_total += len(lines)
        is_ip = bool(lines) and lines[0].startswith("IP-CIDR")
        if not is_ip:
            domain_sets.append(name)
        rx = IP_RULE if is_ip else DOMAIN_RULE
        if bad := [l for l in lines if not rx.match(l)]:
            errors.append(
                f"{label}/surge/{name}.conf 语法非法 {len(bad)} 行，例: {bad[0]!r}"
            )
        if bad := surge.problems(lines):
            errors.append(
                f"{label}/surge/{name}.conf 有 {len(bad)} 行 Surge 会跳过，例: {bad[0]}"
            )
        if len(set(lines)) != len(lines):
            errors.append(
                f"{label}/surge/{name}.conf 有 {len(lines) - len(set(lines))} 行重复"
            )
        want = len(
            {
                ln.strip()
                for ln in up.read_text(encoding="utf-8", errors="ignore").splitlines()
                if ln.strip() and not ln.strip().startswith("#")
            }
        )
        if want != len(lines):
            errors.append(
                f"{label}/surge/{name}.conf 条数与上游不符："
                f"上游 {want}，产物 {len(lines)}"
            )
        errors += check_client_set(base, name, clients.parse_lines(lines), label)

        # mihomo：yaml 条目数 = 头部规则数 = Surge 条数；mrs 合法
        y = base / "mihomo" / f"{name}.yaml"
        if not y.is_file():
            errors.append(f"{label}/mihomo/{name}.yaml 缺失")
            continue
        text = y.read_text(encoding="utf-8")
        head, _, body = text.partition("payload:")
        items = [ln for ln in body.splitlines() if ln.strip()]
        m = re.search(r"^# 规则数: (\d+)$", head, re.M)
        if len(items) != len(lines):
            errors.append(
                f"{label}/mihomo/{name}.yaml 条目 {len(items)} 与 Surge 侧 "
                f"{len(lines)} 不一致（有规则在 mihomo 侧被丢）"
            )
        if not m or int(m.group(1)) != len(items):
            errors.append(f"{label}/mihomo/{name}.yaml 头部规则数与实际条数不符")
        want_beh = "ipcidr" if is_ip else "domain"
        if f"behavior: {want_beh}，" not in head:
            errors.append(f"{label}/mihomo/{name}.yaml 头部 behavior 应为 {want_beh}")
        if is_ip and (
            bad := [i for i in items if not PAYLOAD_IPCIDR.match(i.strip()[3:-1])]
        ):
            errors.append(
                f"{label}/mihomo/{name}.yaml 有非 CIDR 条目，例: {bad[0].strip()}"
            )
        mrs = y.with_suffix(".mrs")
        if not mrs.is_file():
            if require_mrs:
                errors.append(f"{label}/mihomo/{name}.mrs 缺失（yaml 有但 mrs 没生成）")
        elif mrs.stat().st_size == 0:
            errors.append(f"{label}/mihomo/{name}.mrs 为空")
        elif mrs.read_bytes()[:4] != ZSTD_MAGIC:
            errors.append(f"{label}/mihomo/{name}.mrs 不是合法 mrs（zstd 魔数不符）")

    errs, _ = check_client_files(base, label)
    errors += errs

    if domainset_dir is not None:
        mdir = base / "surge-domainset"
        for name in domain_sets:
            up = domainset_dir / f"{name}.txt"
            f = mdir / f"{name}.txt"
            if not up.is_file():
                errors.append(f"{label}/surge-domainset/{name}.txt 上游已无此文件")
            elif not f.is_file():
                errors.append(f"{label}/surge-domainset/{name}.txt 缺失")
            elif f.read_bytes() != up.read_bytes():
                errors.append(f"{label}/surge-domainset/{name}.txt 与上游不一致")
            else:
                mirrored += 1
    return errors, sets, rules_total, mirrored


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--only-custom",
        action="store_true",
        help="只校验 custom/，用于不含上游产物的构建",
    )
    ap.add_argument(
        "--require-mrs",
        action="store_true",
        help="要求 mrs 产物齐全（CI 用；本地无 mihomo 时不要加）",
    )
    a = ap.parse_args()

    dist = ROOT / "dist"
    if not dist.is_dir():
        print("dist/ 不存在", file=sys.stderr)
        return 1

    if a.only_custom:
        cdir = dist / "custom"
        if not cdir.is_dir():
            print("dist/custom/ 不存在", file=sys.stderr)
            return 1
        errors, total_rules = check_custom(dist, a.require_mrs)
        if errors:
            print("校验失败:", file=sys.stderr)
            for e in errors[:40]:
                print(f"  - {e}", file=sys.stderr)
            return 1
        n_surge = len(list((cdir / "surge").glob("*.conf")))
        mihomo = len(list((cdir / "mihomo").glob("*.yaml")))
        mrs = len(list((cdir / "mihomo").glob("*.mrs")))
        print(
            f"校验通过：自定义规则 {n_surge + mihomo + mrs} 个文件 "
            f"/ {total_rules} 条规则（含 {mrs} 个 mrs）"
        )
        return 0

    cfg = tomllib.loads((ROOT / "sources.toml").read_text(encoding="utf-8"))
    errors: list[str] = []
    warnings: list[str] = []
    total_rules = total_files = mirrored = client_files = 0

    for src in cfg.get("sources", []):
        key = src["key"]
        for ds in src["datasets"]:
            base = dist / key / ds["name"]
            src_dir = WORK / key / ds["path"]
            label = f"{key}/{ds['name']}"

            # 纯镜像数据集：只核对与上游逐字节一致
            if ds["kind"] == "mirror":
                if not base.is_dir():
                    continue
                skip = set(ds.get("exclude") or [])
                for f in sorted(base.rglob("*")):
                    if not f.is_file():
                        continue
                    mirrored += 1
                    up = src_dir / f.relative_to(base)
                    if not up.is_file():
                        errors.append(f"{label}/{f.relative_to(base)} 上游已无此文件")
                    elif f.read_bytes() != up.read_bytes():
                        errors.append(f"{label}/{f.relative_to(base)} 与上游不一致")
                    # 有 mihomo 专用版的数据集，mihomo 该引用那份，这里不再告警
                    if (
                        f.suffix == ".yaml"
                        and not ds.get("mihomo_out")
                        and (bad := unsupported_domain_items(f))
                    ):
                        warnings.append(
                            f"{label}/{f.relative_to(base)} 有 {len(bad)} 条 mihomo "
                            f"domain 不支持的通配，会被丢弃，例: {bad[0]!r}"
                        )
                    # 有 Surge 专用版的数据集，Surge 该引用那份，这里不再告警
                    if (
                        f.suffix in {".list", ".conf"}
                        and not ds.get("surge_out")
                        and (bad := surge.problems(rule_lines(f)))
                    ):
                        warnings.append(
                            f"{label}/{f.relative_to(base)} 有 {len(bad)} 行 Surge "
                            f"引用时会跳过，例: {bad[0]}"
                        )
                if ds.get("mihomo_out"):
                    errors += check_mihomo_out(
                        src_dir,
                        dist / key / ds["mihomo_out"],
                        ds.get("exclude"),
                        a.require_mrs,
                    )
                if ds.get("surge_out"):
                    errors += check_surge_out(
                        src_dir, dist / key / ds["surge_out"], ds.get("exclude")
                    )
                if ds.get("clients"):
                    errors += check_clients_tree(src_dir, dist / key, f"{key}")
                    errs, n = check_client_files(dist / key, key)
                    errors += errs
                    client_files += n
                # 上游有但我们漏掉的（排除项除外）
                for up in sorted(src_dir.rglob("*")):
                    if not up.is_file():
                        continue
                    rel = up.relative_to(src_dir)
                    if skip and rel.parts and rel.parts[0] in skip:
                        continue
                    if not (base / rel).is_file():
                        errors.append(f"{label}/{rel} 上游有但产物缺失")
                continue

            if ds["kind"] == "surgeset":
                errs, n_sets, n_rules, n_mirror = check_surgeset(
                    src_dir,
                    WORK / key / ds["domainset"] if ds.get("domainset") else None,
                    base,
                    label,
                    a.require_mrs,
                )
                errors += errs
                total_files += n_sets
                total_rules += n_rules
                mirrored += n_mirror
                client_files += sum(
                    len(list((base / c).glob(f"*{ext}")))
                    for c, (ext, _) in clients.CLIENTS.items()
                )
                continue

            rx = DOMAIN_RULE if ds["kind"] == "domain" else IP_RULE

            surge_dir = base / "surge"
            if not surge_dir.is_dir():
                errors.append(f"{label}/surge/ 不存在")
                continue

            files = sorted(surge_dir.glob("*.conf"))
            if not files:
                errors.append(f"{label}/surge/ 为空")
                continue

            for f in files:
                lines = rule_lines(f)
                total_files += 1
                if not lines:
                    errors.append(f"{label}/surge/{f.name} 没有任何规则")
                    continue
                total_rules += len(lines)

                bad = [l for l in lines if not rx.match(l)]
                if bad:
                    errors.append(
                        f"{label}/surge/{f.name} 语法非法 {len(bad)} 行，例: {bad[0]!r}"
                    )
                if bad := surge.problems(lines):
                    errors.append(
                        f"{label}/surge/{f.name} 有 {len(bad)} 行 Surge 会跳过，"
                        f"例: {bad[0]}"
                    )
                if len(set(lines)) != len(lines):
                    errors.append(
                        f"{label}/surge/{f.name} 有 "
                        f"{len(lines) - len(set(lines))} 行重复"
                    )

                up = src_dir / f"{f.name[: -len('.conf')]}.list"
                # 域名侧由 build.py 优先从 classical/ 转换，条数也按它算
                classical = src_dir / "classical" / up.name
                if ds["kind"] == "domain" and classical.is_file():
                    up = classical
                if ds.get("clients", True):
                    regex = (
                        upstream_regex(classical)
                        if ds["kind"] == "domain" and classical.is_file()
                        else []
                    )
                    errors += check_client_set(
                        base, f.stem, clients.parse_lines(lines + regex), label
                    )
                if up.is_file():
                    want = upstream_count(up, ds["kind"])
                    if want != len(lines):
                        errors.append(
                            f"{label}/surge/{f.name} 条数与上游不符："
                            f"上游 {want}，产物 {len(lines)}"
                        )

            if ds.get("clients", True):
                errs, n = check_client_files(base, label)
                errors += errs
                client_files += n

            # 镜像逐字节比对
            for mdir, msrc in [
                (base / "mihomo", src_dir),
                *[
                    (base / e["out"], WORK / key / e["path"])
                    for e in ds.get("extra_mirror", [])
                ],
            ]:
                if not mdir.is_dir():
                    continue
                if not msrc.is_dir():
                    errors.append(f"{label}/{mdir.name}/ 上游副本缺失")
                    continue
                for f in sorted(mdir.iterdir()):
                    if not f.is_file():
                        continue
                    mirrored += 1
                    up = msrc / f.name
                    if not up.is_file():
                        errors.append(f"{label}/{mdir.name}/{f.name} 上游已无此文件")
                    elif f.read_bytes() != up.read_bytes():
                        errors.append(f"{label}/{mdir.name}/{f.name} 与上游不一致")

    custom_errors, custom_rules = check_custom(dist, a.require_mrs)
    errors += custom_errors
    total_rules += custom_rules

    # GitHub Actions 的 ::warning:: 会出现在运行摘要里，比混在日志中显眼
    prefix = "::warning::" if os.environ.get("GITHUB_ACTIONS") else "警告: "
    for w in warnings:
        print(f"{prefix}{w}", file=sys.stderr)

    if errors:
        print("校验失败:", file=sys.stderr)
        for e in errors[:40]:
            print(f"  - {e}", file=sys.stderr)
        if len(errors) > 40:
            print(f"  …另有 {len(errors) - 40} 条", file=sys.stderr)
        return 1

    print(
        f"校验通过：{total_files} 个规则集 / {total_rules} 条规则，与上游逐条一致"
        + (f"；镜像 {mirrored} 个文件逐字节一致" if mirrored else "")
        + (
            f"；Egern / Loon / 圈 X / 小火箭 {client_files} 个文件自洽"
            if client_files
            else ""
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
