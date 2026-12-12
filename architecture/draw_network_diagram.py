"""Draw architecture/network-diagram.png for the Home SOC Monitoring Lab."""
import math
import sys
import cairocffi as cairo

W, H = 1800, 1150
OUT = sys.argv[1]

surf = cairo.ImageSurface(cairo.FORMAT_ARGB32, W, H)
c = cairo.Context(surf)

INK = (0.13, 0.15, 0.19)
MUTED = (0.42, 0.45, 0.52)
LINE = (0.78, 0.80, 0.84)
BG = (1, 1, 1)
HOST_BG = (0.965, 0.97, 0.98)
NET_BG = (0.93, 0.96, 1.0)
NET_LINE = (0.36, 0.55, 0.85)
SERVER = (0.16, 0.45, 0.80)
ENDPOINT = (0.10, 0.55, 0.43)
ATTACK = (0.80, 0.33, 0.22)
GATE = (0.45, 0.38, 0.75)
WARN = (0.72, 0.45, 0.05)


def rgb(col, a=1.0):
    c.set_source_rgba(col[0], col[1], col[2], a)


def rrect(x, y, w, h, r):
    c.new_sub_path()
    c.arc(x + w - r, y + r, r, -math.pi / 2, 0)
    c.arc(x + w - r, y + h - r, r, 0, math.pi / 2)
    c.arc(x + r, y + h - r, r, math.pi / 2, math.pi)
    c.arc(x + r, y + r, r, math.pi, 3 * math.pi / 2)
    c.close_path()


def font(size, bold=False, mono=False):
    fam = "DejaVu Sans Mono" if mono else "Inter"
    c.select_font_face(fam, cairo.FONT_SLANT_NORMAL,
                       cairo.FONT_WEIGHT_BOLD if bold else cairo.FONT_WEIGHT_NORMAL)
    c.set_font_size(size)


def text(x, y, s, size=18, col=INK, bold=False, mono=False, anchor="l"):
    font(size, bold, mono)
    ext = c.text_extents(s)
    if anchor == "c":
        x -= ext[4] / 2
    elif anchor == "r":
        x -= ext[4]
    rgb(col)
    c.move_to(x, y)
    c.show_text(s)
    return ext[4]


def box(x, y, w, h, fill, stroke, r=14, lw=2, dash=None):
    rrect(x, y, w, h, r)
    rgb(fill)
    c.fill_preserve()
    rgb(stroke)
    c.set_line_width(lw)
    if dash:
        c.set_dash(dash)
    c.stroke()
    c.set_dash([])


def node(x, y, w, h, accent, title, ip, lines, dashed=False):
    box(x, y, w, h, (1, 1, 1), accent, r=14, lw=2.5, dash=[10, 7] if dashed else None)
    rrect(x, y, w, 54, 14)
    rgb(accent, 0.10 if not dashed else 0.06)
    c.fill()
    text(x + 20, y + 35, title, 22, accent, bold=True)
    text(x + w - 20, y + 35, ip, 18, accent, bold=True, mono=True, anchor="r")
    yy = y + 86
    for ln in lines:
        if ln.startswith("#"):
            text(x + 20, yy, ln[1:], 15, MUTED, bold=True)
        else:
            text(x + 20, yy, ln, 16, INK)
        yy += 27


def arrow(pts, col, lw=2.5, dash=None, both=False, head=13):
    rgb(col)
    c.set_line_width(lw)
    if dash:
        c.set_dash(dash)
    c.move_to(*pts[0])
    for p in pts[1:]:
        c.line_to(*p)
    c.stroke()
    c.set_dash([])

    def tip(p_from, p_to):
        ang = math.atan2(p_to[1] - p_from[1], p_to[0] - p_from[0])
        c.move_to(*p_to)
        c.line_to(p_to[0] - head * math.cos(ang - 0.42), p_to[1] - head * math.sin(ang - 0.42))
        c.line_to(p_to[0] - head * math.cos(ang + 0.42), p_to[1] - head * math.sin(ang + 0.42))
        c.close_path()
        rgb(col)
        c.fill()

    tip(pts[-2], pts[-1])
    if both:
        tip(pts[1], pts[0])


def label(x, y, s, col, size=15, mono=False, bg=True):
    font(size, bold=True, mono=mono)
    ext = c.text_extents(s)
    if bg:
        rrect(x - 8, y - size - 4, ext[4] + 16, size + 14, 7)
        rgb((1, 1, 1))
        c.fill_preserve()
        rgb(col, 0.55)
        c.set_line_width(1.2)
        c.stroke()
    text(x, y, s, size, col, bold=True, mono=mono)


# ---------------------------------------------------------------- canvas
rgb(BG)
c.paint()

text(60, 70, "Home SOC Monitoring Lab - Network Architecture", 34, INK, bold=True)
text(60, 106, "All VMs and tests run inside one Windows host on an isolated VirtualBox NAT Network. "
     "No inbound access from the LAN or internet.", 18, MUTED)

# ---------------------------------------------------------------- host
HX, HY, HW, HH = 40, 140, 1720, 900
box(HX, HY, HW, HH, HOST_BG, LINE, r=22, lw=2)
text(HX + 28, HY + 44, "Windows 11 host", 24, INK, bold=True)
text(HX + 260, HY + 44, "i9-9900K  |  32 GB RAM  |  Oracle VirtualBox 7.2.8", 18, MUTED)

# admin tools on host
box(HX + 28, HY + 72, 360, 168, (1, 1, 1), LINE, r=12)
text(HX + 48, HY + 106, "Analyst workstation (host)", 19, INK, bold=True)
text(HX + 48, HY + 138, "Browser  ->  https://127.0.0.1:8443", 15, INK, mono=True)
text(HX + 48, HY + 164, "PowerShell ssh / scp", 15, INK, mono=True)
text(HX + 48, HY + 190, "  -p 2222  soc-server", 15, INK, mono=True)
text(HX + 48, HY + 216, "  -p 2223  endpoint-01", 15, INK, mono=True)

# ---------------------------------------------------------------- NAT gateway
GX, GY, GW, GH = HX + 470, HY + 72, 620, 168
box(GX, GY, GW, GH, (1, 1, 1), GATE, r=12, lw=2.5)
text(GX + 20, GY + 34, "VirtualBox NAT Network gateway", 20, GATE, bold=True)
text(GX + GW - 20, GY + 34, "192.168.50.1", 18, GATE, bold=True, mono=True, anchor="r")
text(GX + 20, GY + 66, "Port forwards bound to 127.0.0.1 only:", 15, MUTED, bold=True)
text(GX + 20, GY + 94, "127.0.0.1:2222 -> 192.168.50.10:22   (SSH soc-server)", 15, INK, mono=True)
text(GX + 20, GY + 120, "127.0.0.1:2223 -> 192.168.50.20:22   (SSH endpoint-01)", 15, INK, mono=True)
text(GX + 20, GY + 146, "127.0.0.1:8443 -> 192.168.50.10:443  (Wazuh dashboard)", 15, INK, mono=True)

# internet
IX, IY = HX + 1250, HY + 72
box(IX, IY, 440, 168, (1, 1, 1), LINE, r=12, dash=[8, 6])
text(IX + 20, IY + 36, "Internet (outbound only)", 20, MUTED, bold=True)
text(IX + 20, IY + 70, "apt updates, Wazuh packages", 16, INK)
text(IX + 20, IY + 98, "DNS 8.8.8.8, 1.1.1.1", 16, INK, mono=True)
text(IX + 20, IY + 132, "No inbound path to any VM", 16, ATTACK, bold=True)

# host -> gateway (admin)
arrow([(HX + 388, HY + 156), (GX, GY + 84)], GATE, lw=2.5)
# gateway -> internet (outbound NAT)
arrow([(GX + GW, GY + 84), (IX, IY + 84)], MUTED, lw=2, dash=[9, 6])
label(GX + GW + 16, GY + 72, "NAT out", MUTED, 14)

# ---------------------------------------------------------------- soclab network
NX, NY, NW, NH = HX + 28, HY + 300, HW - 56, 572
box(NX, NY, NW, NH, NET_BG, NET_LINE, r=18, lw=2.5)
text(NX + 24, NY + 40, "NAT Network  \"soclab\"", 22, NET_LINE, bold=True)
text(NX + 300, NY + 40, "192.168.50.0/24  |  DHCP off, static IPs  |  IPv6 off", 18, NET_LINE, mono=True)

# gateway -> network
arrow([(GX + GW / 2, GY + GH), (GX + GW / 2, NY)], GATE, lw=2.5, both=True)

# nodes
SX, SY, SW, SH = NX + 40, NY + 80, 560, 300
node(SX, SY, SW, SH, SERVER, "soc-server", "192.168.50.10", [
    "#ROLE: SIEM (all-in-one)",
    "Ubuntu Server 24.04 LTS  |  8 GB, 4 vCPU, 50 GB",
    "Wazuh 4.14.11: manager, indexer, dashboard",
    "Custom rules 100100-100108 (v3.1)",
    "Listens: 1514/tcp agent events",
    "         1515/tcp agent enrolment, 443/tcp UI",
    "Also: scripted test source (sshpass)",
])

EX, EY, EW, EH = NX + NW - 600, NY + 80, 560, 300
node(EX, EY, EW, EH, ENDPOINT, "endpoint-01", "192.168.50.20", [
    "#ROLE: monitored endpoint",
    "Ubuntu Server 24.04 LTS  |  2 GB, 2 vCPU, 20 GB",
    "Wazuh agent 4.14.11 (version held)",
    "Logs: journald (sshd, sudo, useradd, logind)",
    "FIM real-time: /etc, /opt/soc-lab",
    "OpenSSH server (password auth for tests)",
    "Test account: labtest (sudo group)",
])

KX, KY, KW, KH = NX + NW / 2 - 230, NY + 420, 460, 128
box(KX, KY, KW, KH, (1, 1, 1), ATTACK, r=14, lw=2, dash=[10, 7])
text(KX + 20, KY + 36, "kali (optional, not used)", 20, ATTACK, bold=True)
text(KX + KW - 20, KY + 36, "192.168.50.30", 17, ATTACK, bold=True, mono=True, anchor="r")
text(KX + 20, KY + 70, "Reserved for authorized lab testing.", 16, INK)
text(KX + 20, KY + 98, "Tests ran from soc-server instead.", 16, MUTED)

# agent -> manager
ay = SY + 120
arrow([(EX, ay), (SX + SW, ay)], ENDPOINT, lw=3)
label(SX + SW + 40, ay - 14, "agent events  1514/tcp  (enrol 1515)", ENDPOINT, 15)

# test traffic server -> endpoint ssh
ty = SY + 232
arrow([(SX + SW, ty), (EX, ty)], ATTACK, lw=2.5, dash=[11, 7])
label(SX + SW + 40, ty - 14, "authorized test SSH  ->  22/tcp", ATTACK, 15)

# ---------------------------------------------------------------- legend / footer
LY = HY + HH + 40
items = [
    (GATE, None, "admin access via 127.0.0.1 port forward"),
    (ENDPOINT, None, "Wazuh agent -> manager"),
    (ATTACK, [11, 7], "authorized test traffic"),
    (MUTED, [9, 6], "outbound NAT (updates)"),
]
x = 60
for col, dash, lab in items:
    arrow([(x, LY), (x + 50, LY)], col, lw=2.5, dash=dash, head=10)
    w = text(x + 62, LY + 6, lab, 16, INK)
    x += 62 + w + 46
text(60, LY + 42, "Not exposed: no bridged adapter, no LAN access, port forwards bound to loopback (127.0.0.1) only.",
     16, MUTED)

surf.write_to_png(OUT)
print("wrote", OUT)
