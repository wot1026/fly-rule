"""把规则转成 Egern / Loon / 圈 X（Quantumult X）/ 小火箭（Shadowrocket）的规则集格式。

输入是 (类型, 值) 列表，类型用 Surge / classical 的写法：

    DOMAIN / DOMAIN-SUFFIX / DOMAIN-KEYWORD / DOMAIN-WILDCARD / DOMAIN-REGEX
    IP-CIDR / IP-CIDR6 / IP-ASN / GEOIP / DEST-PORT / USER-AGENT / URL-REGEX

（mihomo 写法的 DST-PORT 在 normalize 里统一成 Surge 的 DEST-PORT。）

产物：

    egern/<n>.yaml   Egern 规则集（domain_suffix_set: 这种按类型分组的 YAML）
    loon/<n>.list    Loon 远程规则（写法与 Surge 基本一致，IP 行自带 no-resolve）
    qx/<n>.list      圈 X filter_remote（小写类型 + 策略列）
    shadowrocket/<n>.list
                     小火箭 RULE-SET（IPv6 也写 IP-CIDR，端口写 DST-PORT）

各客户端都有表达不了的规则，转换时跳过并在文件头注明数量，不会悄悄丢：

    规则类型          Egern   Loon   圈 X                小火箭
    DOMAIN-SUFFIX     ✓       ✓      ✓ (host-suffix)     ✓
    DOMAIN-KEYWORD    ✓       ✓      ✓ (host-keyword)    ✓
    DOMAIN-WILDCARD   ✓       ✓ (*)  ✓ (host-wildcard)   ✓
    DOMAIN-REGEX      ✓       ✗      ✗                   ✗
    IP-CIDR / CIDR6   ✓       ✓      ✓                   ✓ (‡)
    IP-ASN            ✓       ✓      ✓                   ✓
    GEOIP             ✓       ✓      ✓                   ✓
    DEST-PORT         ✓ (†)   ✓      ✗                   ✓ (§)
    USER-AGENT        ✓       ✓      ✓                   ✓
    URL-REGEX         ✓       ✓      ✗                   ✓
    PROCESS-NAME 等   ✗       ✗      ✗                   ✗

(*) Loon 官方把 DOMAIN-WILDCARD 标为 Build 1008+，更老的版本如何处理这一行
    官方没有说明。
(†) Egern 的 dest_port_set 官方只写了单端口、区间和逗号混写，没有 >= 这类比较
    写法（Surge / Loon 有），带比较运算符的端口值在 Egern 里跳过。
(‡) 小火箭手册里 IP-CIDR 同时匹配 IPv4 与 IPv6，没有列 IP-CIDR6，统一写 IP-CIDR。
(§) 小火箭写作 DST-PORT，手册只给了单端口示例，其他写法跳过。

类型白名单与键名对过官方文档：Egern 的规则页（规则集字段表）、Loon 的域名 / IP /
HTTP / 端口规则页、圈 X 官方 sample.conf 的 [filter_local]；小火箭没有官方文档，
对照的是社区手册 LOWERTOP/Shadowrocket 的「规则类型」一节。仍然没有像 Surge 那样
用官方 CLI 实测，verify.py 只能保证语法与条数自洽。圈 X 的 no-resolve 在官方
sample 里没有示例，沿用社区规则集的写法。

IP 类规则（含 GEOIP）的 no-resolve：Loon / 圈 X / 小火箭是逐行写在规则里的，这里一律
加上，避免规则集被放在域名规则之前时触发 DNS 解析；Egern 是规则集顶层的
`no_resolve: true`，含 IP / ASN / GEOIP 时写入。
"""

from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import Path

# ---- 各客户端的类型映射 -------------------------------------------------

EGERN_KEY = {
    "DOMAIN": "domain_set",
    "DOMAIN-SUFFIX": "domain_suffix_set",
    "DOMAIN-KEYWORD": "domain_keyword_set",
    "DOMAIN-REGEX": "domain_regex_set",
    "DOMAIN-WILDCARD": "domain_wildcard_set",
    "GEOIP": "geoip_set",
    "IP-CIDR": "ip_cidr_set",
    "IP-CIDR6": "ip_cidr6_set",
    "IP-ASN": "asn_set",
    "USER-AGENT": "user_agent_set",
    "URL-REGEX": "url_regex_set",
    "DEST-PORT": "dest_port_set",
}
# 输出顺序固定，产物可复现、diff 干净
EGERN_ORDER = list(EGERN_KEY.values())
EGERN_IP_KEYS = {"geoip_set", "ip_cidr_set", "ip_cidr6_set", "asn_set"}
# Egern 的 dest_port_set：单端口或闭区间（80 / 8000-9000）。Surge / Loon 的
# >=443 这类比较写法官方文档里没有，不转。
EGERN_PORT = re.compile(r"\d{1,5}(?:-\d{1,5})?")

LOON_TYPES = {
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "DOMAIN-WILDCARD",
    "IP-CIDR",
    "IP-CIDR6",
    "IP-ASN",
    "GEOIP",
    "DEST-PORT",
    "USER-AGENT",
    "URL-REGEX",
}

QX_TYPE = {
    "DOMAIN": "host",
    "DOMAIN-SUFFIX": "host-suffix",
    "DOMAIN-KEYWORD": "host-keyword",
    "DOMAIN-WILDCARD": "host-wildcard",
    "IP-CIDR": "ip-cidr",
    "IP-CIDR6": "ip6-cidr",
    "IP-ASN": "ip-asn",
    "GEOIP": "geoip",
    "USER-AGENT": "user-agent",
}

# 小火箭支持的类型与 Loon 相同，差别在写法（见 render_shadowrocket）
SHADOWROCKET_TYPES = LOON_TYPES
SHADOWROCKET_RENAME = {"IP-CIDR6": "IP-CIDR", "DEST-PORT": "DST-PORT"}

IP_KINDS = {"IP-CIDR", "IP-CIDR6", "IP-ASN", "GEOIP"}

# 圈 X 的 filter_remote 每行要带策略；引用时用 force-policy 覆盖。
# 这里写内置的 proxy，万一没写 force-policy 也不会指向一个不存在的策略名。
QX_POLICY = "proxy"

Rule = tuple[str, str]


# ---- 输入解析 ----------------------------------------------------------


def _norm_asn(value: str) -> str:
    v = value.strip()
    return v[2:] if v.upper().startswith("AS") else v


# 值里可以合法带逗号的类型（正则、UA、复合规则）：行尾没有 no-resolve 之类的
# 选项，整段都是值，不能按第一个逗号截断。
WHOLE_VALUE_KINDS = {"DOMAIN-REGEX", "URL-REGEX", "USER-AGENT", "AND", "OR", "NOT"}


def normalize(rules: list[Rule]) -> list[Rule]:
    """IP-CIDR / IP-CIDR6 按地址族纠正，IP-ASN 去掉 AS 前缀，DST-PORT 改成
    Surge 的 DEST-PORT，GEOIP 国家码大写，并去重。"""
    out: list[Rule] = []
    seen: set[Rule] = set()
    for kind, value in rules:
        k, v = kind, value
        if k in ("IP-CIDR", "IP-CIDR6"):
            k = "IP-CIDR6" if ":" in v else "IP-CIDR"
        elif k == "IP-ASN":
            v = _norm_asn(v)
        elif k == "DST-PORT":
            k = "DEST-PORT"
        elif k == "GEOIP":
            v = v.upper()
        if (k, v) not in seen:
            seen.add((k, v))
            out.append((k, v))
    return out


# Surge 规则集文件的注释行可以以 # // ; 开头
COMMENT_PREFIXES = ("#", "//", ";")


def parse_lines(lines: list[str]) -> list[Rule]:
    """classical / Surge 风格的行 -> (类型, 值)，去重并保持原顺序。

    行尾的 `,no-resolve` 等选项丢掉（Loon / 圈 X 由本模块统一加，Egern 用顶层
    选项）。正则与 UA 的值可以带逗号，整段保留。识别不了的类型原样保留，交给
    转换函数当作不支持的类型跳过并计数。
    """
    rules: list[Rule] = []
    for raw in lines:
        stripped = raw.strip()
        if not stripped or stripped.startswith(COMMENT_PREFIXES) or "," not in stripped:
            continue
        kind, _, rest = stripped.partition(",")
        kind = kind.strip().upper()
        value = rest.strip() if kind in WHOLE_VALUE_KINDS else rest.split(",", 1)[0]
        value = value.strip()
        if value:
            rules.append((kind, value))
    return normalize(rules)


def parse_domainset(lines: list[str]) -> list[Rule]:
    """Surge DOMAIN-SET 的裸域名行：`.x.com` 是后缀匹配，`x.com` 是精确匹配。"""
    out: list[Rule] = []
    seen: set[Rule] = set()
    for raw in lines:
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(COMMENT_PREFIXES):
            continue
        if line.startswith("+."):
            rule = ("DOMAIN-SUFFIX", line[2:])
        elif line.startswith("."):
            rule = ("DOMAIN-SUFFIX", line[1:])
        else:
            rule = ("DOMAIN", line)
        if rule[1] and rule not in seen:
            seen.add(rule)
            out.append(rule)
    return out


# ---- 渲染 --------------------------------------------------------------


def _yq(value: str) -> str:
    """YAML 单引号字符串。"""
    return "'" + value.replace("'", "''") + "'"


def _head(title: str, label: str, count: int, skipped: list[Rule]) -> str:
    h = f"# {title}\n# 由 fly-rule 自 {label} 转换，请勿手工编辑\n# 规则数: {count}\n"
    if skipped:
        kinds = sorted({k for k, _ in skipped})
        k, v = skipped[0]
        h += (
            f"# 跳过该客户端表达不了的 {len(skipped)} 条"
            f"（{', '.join(kinds)}），例: {k},{v}\n"
        )
    return h


def render_egern(
    rules: list[Rule], title: str, label: str
) -> tuple[str, int, list[Rule]]:
    groups: dict[str, list[str]] = {}
    skipped: list[Rule] = []
    for kind, value in rules:
        key = EGERN_KEY.get(kind)
        if key is None or (kind == "DEST-PORT" and not EGERN_PORT.fullmatch(value)):
            skipped.append((kind, value))
            continue
        # ASN：官方规则集示例写 "AS15169"；规则里数字与 AS 前缀都接受，跟示例保持一致
        item = f"AS{value}" if key == "asn_set" else value
        groups.setdefault(key, []).append(item)
    count = sum(len(v) for v in groups.values())
    if not count:
        return "", 0, skipped
    body = _head(title, label, count, skipped)
    if EGERN_IP_KEYS & groups.keys():
        body += "no_resolve: true\n"
    for key in EGERN_ORDER:
        if key in groups:
            body += f"{key}:\n" + "".join(f"  - {_yq(v)}\n" for v in groups[key])
    return body, count, skipped


def render_loon(
    rules: list[Rule], title: str, label: str
) -> tuple[str, int, list[Rule]]:
    lines: list[str] = []
    skipped: list[Rule] = []
    for kind, value in rules:
        if kind not in LOON_TYPES:
            skipped.append((kind, value))
        elif kind in IP_KINDS:
            lines.append(f"{kind},{value},no-resolve")
        else:
            lines.append(f"{kind},{value}")
    if not lines:
        return "", 0, skipped
    return (
        _head(title, label, len(lines), skipped) + "\n".join(lines) + "\n",
        len(lines),
        skipped,
    )


def render_qx(rules: list[Rule], title: str, label: str) -> tuple[str, int, list[Rule]]:
    lines: list[str] = []
    skipped: list[Rule] = []
    for kind, value in rules:
        qt = QX_TYPE.get(kind)
        if qt is None:
            skipped.append((kind, value))
            continue
        # GEOIP 国家码：官方 sample 写 geoip, cn（小写）
        shown = value.lower() if kind == "GEOIP" else value
        if kind in IP_KINDS:
            lines.append(f"{qt}, {shown}, {QX_POLICY}, no-resolve")
        else:
            lines.append(f"{qt}, {shown}, {QX_POLICY}")
    if not lines:
        return "", 0, skipped
    head = _head(title, label, len(lines), skipped)
    head += f"# 引用时请加 force-policy 覆盖策略列（这里统一写的是 {QX_POLICY}）\n"
    return head + "\n".join(lines) + "\n", len(lines), skipped


def render_shadowrocket(
    rules: list[Rule], title: str, label: str
) -> tuple[str, int, list[Rule]]:
    lines: list[str] = []
    skipped: list[Rule] = []
    for kind, value in rules:
        if kind not in SHADOWROCKET_TYPES or (
            kind == "DEST-PORT" and not value.isdigit()
        ):
            skipped.append((kind, value))
            continue
        line = f"{SHADOWROCKET_RENAME.get(kind, kind)},{value}"
        lines.append(f"{line},no-resolve" if kind in IP_KINDS else line)
    if not lines:
        return "", 0, skipped
    return (
        _head(title, label, len(lines), skipped) + "\n".join(lines) + "\n",
        len(lines),
        skipped,
    )


Renderer = Callable[[list[Rule], str, str], tuple[str, int, list[Rule]]]

# 客户端目录名 -> (扩展名, 渲染函数)
CLIENTS: dict[str, tuple[str, Renderer]] = {
    "egern": (".yaml", render_egern),
    "loon": (".list", render_loon),
    "qx": (".list", render_qx),
    "shadowrocket": (".list", render_shadowrocket),
}


def emit(  # noqa: PLR0913
    rules: list[Rule],
    root: Path,
    stem: str,
    title: str,
    label: str,
    *,
    sub: str = "",
) -> dict[str, tuple[int, int]]:
    """写出各客户端的文件到 root/<client>/<sub>/<stem>.<ext>。

    返回 {客户端: (写出条数, 跳过条数)}。某客户端一条都转不出来就不写文件
    （与 Surge 侧「空规则集不发布」一致），条数记 0。
    """
    stats: dict[str, tuple[int, int]] = {}
    for client, (ext, render) in CLIENTS.items():
        text, count, skipped = render(rules, title, label)
        stats[client] = (count, len(skipped))
        if not count:
            continue
        out = root / client / sub if sub else root / client
        out.mkdir(parents=True, exist_ok=True)
        (out / f"{stem}{ext}").write_text(text, encoding="utf-8")
    return stats


# ---- 供 verify.py 使用的行级语法 --------------------------------------

_V4 = r"\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}"
_V6 = r"[0-9A-Fa-f:]+/\d{1,3}"
_VAL = r"[^,\s]+"

LOON_LINE = re.compile(
    rf"^(?:(?:DOMAIN|DOMAIN-SUFFIX|DOMAIN-KEYWORD|DOMAIN-WILDCARD|USER-AGENT|URL-REGEX),.+"
    rf"|DEST-PORT,[0-9<>=-]+"
    rf"|GEOIP,[A-Z]{{2}},no-resolve"
    rf"|IP-CIDR,{_V4},no-resolve|IP-CIDR6,{_V6},no-resolve|IP-ASN,\d+,no-resolve)$"
)
QX_LINE = re.compile(
    rf"^(?:(?:host|host-suffix|host-keyword|host-wildcard),\s{_VAL},\s{QX_POLICY}"
    rf"|user-agent,\s.+,\s{QX_POLICY}"
    rf"|ip-cidr,\s{_V4},\s{QX_POLICY},\sno-resolve"
    rf"|ip6-cidr,\s{_V6},\s{QX_POLICY},\sno-resolve"
    rf"|ip-asn,\s\d+,\s{QX_POLICY},\sno-resolve"
    rf"|geoip,\s[a-z]{{2}},\s{QX_POLICY},\sno-resolve)$"
)
SHADOWROCKET_LINE = re.compile(
    rf"^(?:(?:DOMAIN|DOMAIN-SUFFIX|DOMAIN-KEYWORD|DOMAIN-WILDCARD|USER-AGENT|URL-REGEX),.+"
    rf"|DST-PORT,\d+"
    rf"|GEOIP,[A-Z]{{2}},no-resolve"
    rf"|IP-CIDR,(?:{_V4}|{_V6}),no-resolve|IP-ASN,\d+,no-resolve)$"
)
EGERN_ITEM = re.compile(r"^  - '(?:[^']|'')*'$")
EGERN_KEYLINE = re.compile(r"^(" + "|".join(EGERN_ORDER) + r"):$")


def check_file(path: Path, client: str) -> list[str]:
    """校验单个产物：语法合法、无重复、头部「规则数」与实际条数一致。"""
    errors: list[str] = []
    text = path.read_text(encoding="utf-8")
    m = re.search(r"^# 规则数: (\d+)$", text, re.M)
    if not m:
        return ["头部缺少「规则数」"]
    want = int(m.group(1))

    if client == "egern":
        items, keys = [], []
        for ln in text.splitlines():
            if not ln or ln.startswith("#") or ln == "no_resolve: true":
                continue
            if EGERN_KEYLINE.match(ln):
                keys.append(ln)
            elif EGERN_ITEM.match(ln):
                items.append(ln)
            else:
                errors.append(f"格式非法行: {ln!r}")
                break
        n = len(items)
        if len(set(keys)) != len(keys):
            errors.append("有重复的分组键")
        has_ip = any(k.rstrip(":") in EGERN_IP_KEYS for k in keys)
        if has_ip != ("\nno_resolve: true\n" in text):
            errors.append("no_resolve 与是否含 IP 规则不符")
    else:
        rx = {"loon": LOON_LINE, "qx": QX_LINE, "shadowrocket": SHADOWROCKET_LINE}[
            client
        ]
        lines = [ln for ln in text.splitlines() if ln and not ln.startswith("#")]
        bad = [ln for ln in lines if not rx.match(ln)]
        if bad:
            errors.append(f"语法非法 {len(bad)} 行，例: {bad[0]!r}")
        if len(set(lines)) != len(lines):
            errors.append("有重复行")
        n = len(lines)

    if n != want:
        errors.append(f"头部规则数 {want} 与实际 {n} 不符")
    if n == 0:
        errors.append("没有任何规则")
    return errors
