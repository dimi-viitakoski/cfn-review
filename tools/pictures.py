"""Draw the pictures of the guides, as SVG files in docs/images/.

    python3 -I tools/pictures.py

Change a picture here, never in the SVG file: a test compares the two. The text in the pictures
comes from real reviews of examples/shop and examples/stacks, so look at those again after a
change to a report.
"""

from collections.abc import Sequence
from html import escape
from pathlib import Path

IMAGES = Path(__file__).parent.parent / "docs" / "images"
COMMAND = "./cfn-review"
REPORTS = "cfn-reviews"

SANS = "Segoe UI, system-ui, -apple-system, Helvetica, Arial, sans-serif"
MONO = "ui-monospace, Consolas, Menlo, monospace"
PAGE, CARD, LINE = "#161615", "#232321", "#4a4a43"
TITLE, INK, SOFT = "#ffffff", "#d2d2cc", "#a3a39c"
GREEN, BLUE, RED = "#2fb98a", "#60a5fa", "#e5534b"
ORANGE, YELLOW, GREY = "#fb923c", "#e3b341", "#8f8f87"
BADGE = "#1d4ed8"
CROSS = "\N{MULTIPLICATION SIGN}"


def text(x: float, y: float, words: str, size: int = 16, colour: str = INK, **more: str) -> str:
    """One line of text. `more` may say bold="yes", mono="yes" or anchor="middle"."""
    font = MONO if "mono" in more else SANS
    weight = ' font-weight="600"' if "bold" in more else ""
    anchor = f' text-anchor="{more["anchor"]}"' if "anchor" in more else ""
    return (
        f'<text x="{x}" y="{y}" font-family="{font}" font-size="{size}" fill="{colour}"'
        f'{weight}{anchor} xml:space="preserve">{escape(words)}</text>'
    )


def box(x: float, y: float, w: float, h: float, edge: str = LINE, fill: str = CARD) -> str:
    return (
        f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="8" fill="{fill}" stroke="{edge}"'
        ' stroke-width="1.5"/>'
    )


def node(x: float, y: float, w: float, title: str, below: str, edge: str = LINE) -> str:
    """A box with a name and a small line under it."""
    middle = x + w / 2
    return (
        box(x, y, w, 58, edge)
        + text(middle, y + 25, title, 16, TITLE, bold="yes", anchor="middle")
        + text(middle, y + 45, below, 13, SOFT, anchor="middle")
    )


def arrow(points: Sequence[tuple[float, float]], colour: str = SOFT, dashed: bool = False) -> str:
    path = "M" + " L".join(f"{x} {y}" for x, y in points)
    dash = ' stroke-dasharray="6 5"' if dashed else ""
    (x0, y0), (x, y) = points[-2:]
    if x == x0:
        s = 1 if y > y0 else -1
        head = f"M{x - 6} {y - 9 * s} L{x} {y} L{x + 6} {y - 9 * s}"
    else:
        s = 1 if x > x0 else -1
        head = f"M{x - 9 * s} {y - 6} L{x} {y} L{x - 9 * s} {y + 6}"
    style = f'fill="none" stroke="{colour}" stroke-width="2"'
    return f'<path d="{path}" {style}{dash}/><path d="{head}" {style}/>'


def badge(x: float, y: float, label: str) -> str:
    return (
        f'<circle cx="{x}" cy="{y}" r="14" fill="{BADGE}" stroke="#fff" stroke-width="2"/>'
        + text(x, y + 5.5, label, 16, TITLE, bold="yes", anchor="middle")
    )


def ring(x: float, y: float, w: float, h: float, label: str) -> str:
    """A frame around a part of the picture, with its number."""
    frame = (
        f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="8" fill="none" stroke="{BLUE}"'
        ' stroke-width="2"/>'
    )
    return frame + badge(x + w, y, label)


def picture(width: int, height: int, title: str, parts: Sequence[str]) -> str:
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" role="img">\n'
        f"<title>{escape(title)}</title>\n"
        f'<rect width="{width}" height="{height}" rx="12" fill="{PAGE}"/>\n'
        + "\n".join(parts)
        + "\n</svg>\n"
    )


def how_it_works() -> str:
    parts = [text(40, 44, "Your project", 18, TITLE, bold="yes")]
    for i, name in enumerate(("main.yaml", "network.yaml", "data.yaml")):
        parts += [box(40, 64 + 54 * i, 190, 42), text(58, 91 + 54 * i, name, 16, mono="yes")]
    parts += [
        arrow([(244, 139), (312, 139)]),
        text(278, 126, "reads", 14, SOFT, anchor="middle"),
        box(326, 40, 290, 200, GREEN),
        text(471, 74, "cfn-review", 20, TITLE, bold="yes", anchor="middle"),
        text(362, 104, "1  joins your templates", 16),
        text(362, 130, "2  follows their connections", 16),
        text(362, 156, "3  applies the rules", 16),
        text(471, 196, "a closed box: no network,", 14, GREEN, anchor="middle"),
        text(471, 216, "never changes your files", 14, GREEN, anchor="middle"),
        arrow([(630, 94), (698, 94)]),
        arrow([(630, 192), (698, 192)]),
        node(712, 65, 210, "Short summary", "in your terminal"),
        node(712, 163, 210, "Full report", "a page for your browser"),
    ]
    return picture(960, 280, "Templates go in; a short summary and a full report come out", parts)


def terminal(numbered: bool = False) -> str:
    """The end of a review of examples/shop, in a wide window. Numbers explain it in a guide."""
    parts = [
        f'<path d="M0 40V12Q0 0 12 0H948Q960 0 960 12V40Z" fill="{CARD}"/>',
        *(
            f'<circle cx="{24 + 22 * i}" cy="20" r="6" fill="{colour}"/>'
            for i, colour in enumerate((RED, YELLOW, GREEN))
        ),
        text(32, 74, f"$ {COMMAND} examples/shop", 15, SOFT, mono="yes"),
        text(32, 118, f"{CROSS} Not ready", 15, RED, mono="yes", bold="yes"),
        text(150, 118, "Fix the critical and high findings before you deploy.", 15, mono="yes"),
    ]
    levels = (
        (CROSS, "Critical", 0, "fix immediately", GREY),
        ("▲", "High", 1, "fix before you deploy", ORANGE),
        ("◆", "Medium", 1, "fix before others rely on it", YELLOW),
        ("●", "Low", 1, "fix when convenient", INK),
        ("i", "Info", 0, "no action needed", GREY),
    )
    for i, (icon, name, count, meaning, colour) in enumerate(levels):
        y = 164 + 24 * i
        parts += [
            text(32, y, icon, 15, colour, mono="yes"),
            text(54, y, name, 15, colour, mono="yes"),
            text(330, y, str(count), 15, colour, mono="yes"),
            text(366, y, meaning, 15, GREY, mono="yes"),
        ]
        if count:
            parts.append(f'<rect x="150" y="{y - 11}" width="36" height="12" fill="{colour}"/>')
    parts.append(text(32, 310, "Fix these first", 15, TITLE, mono="yes", bold="yes"))
    first = (
        ("▲", "high", "nested/data.yaml:11", "Database in a public subnet", "SEC-006", ORANGE),
        ("◆", "medium", "nested/data.yaml:12", "No alarm when something breaks", "OPS-001", YELLOW),
    )
    for i, (icon, level, place, title, rule, colour) in enumerate(first):
        y = 336 + 24 * i
        parts += [
            text(32, y, icon, 15, colour, mono="yes"),
            text(54, y, level, 15, colour, mono="yes"),
            text(130, y, "examples/shop/" + place, 15, SOFT, mono="yes"),
            text(480, y, title, 15, mono="yes"),
            text(800, y, rule, 15, BLUE, mono="yes"),
        ]
    parts += [
        text(32, 408, "Full report:", 15, SOFT, mono="yes"),
        text(160, 408, f"/home/you/{REPORTS}/shop/report.html", 15, mono="yes"),
    ]
    title = "The result of a review in the terminal"
    if not numbered:
        return picture(960, 444, title, parts)
    parts += [
        ring(22, 98, 700, 32, "1"),
        ring(22, 142, 700, 132, "2"),
        ring(22, 316, 890, 56, "3"),
        ring(22, 388, 700, 32, "4"),
    ]
    return picture(960, 444, f"{title}, with four numbers", parts)


def shop() -> str:
    """The mistake in examples/shop, before and after the route is gone."""
    parts = []
    for left, heading, open_way in (
        (0, "Before", True),
        (480, "After you delete the route", False),
    ):
        edge = ORANGE if open_way else LINE
        parts += [
            text(left + 40, 44, heading, 18, TITLE, bold="yes"),
            node(left + 40, 64, 170, "The internet", "everyone"),
            arrow([(left + 210, 93), (left + 268, 93)], edge if open_way else SOFT),
            node(left + 270, 64, 170, "Gateway", "network.yaml", edge),
            node(left + 270, 194, 170, "Routes", "network.yaml", edge),
            node(left + 40, 194, 170, "SubnetA, SubnetB", "network.yaml", edge),
            node(left + 40, 304, 170, "Database", "data.yaml", edge if open_way else GREEN),
            arrow([(left + 270, 223), (left + 212, 223)], edge if open_way else SOFT),
            arrow([(left + 125, 252), (left + 125, 302)], edge if open_way else SOFT),
        ]
        if open_way:
            parts += [
                arrow([(left + 355, 122), (left + 355, 192)], ORANGE),
                text(left + 343, 164, "ToInternet", 15, ORANGE, mono="yes", anchor="end"),
                text(left + 232, 328, "The database is in", 15, ORANGE),
                text(left + 232, 350, "public subnets.", 15, ORANGE),
            ]
        else:
            parts += [
                text(left + 355, 164, "no route", 15, GREEN, anchor="middle"),
                text(left + 232, 328, "The same subnets", 15, GREEN),
                text(left + 232, 350, "are private now.", 15, GREEN),
            ]
    parts.append(f'<path d="M480 30V362" stroke="{LINE}" stroke-width="1.5"/>')
    return picture(960, 392, "The database and its subnets, before and after", parts)


def report() -> str:
    """A map of the HTML report, with letters on its parts."""
    parts = [
        text(48, 52, "Review of shop", 22, TITLE, bold="yes"),
        box(48, 72, 864, 122),
        f'<rect x="48" y="72" width="5" height="122" fill="{RED}"/>',
        text(74, 102, "Not ready", 19, TITLE, bold="yes"),
        text(74, 126, "Fix the critical and high findings before you deploy.", 15, SOFT),
    ]
    for i, (name, count, colour) in enumerate(
        (
            ("Critical", 0, GREY),
            ("High", 1, ORANGE),
            ("Medium", 1, YELLOW),
            ("Low", 1, INK),
            ("Info", 0, GREY),
        )
    ):
        parts += [
            text(74 + 160 * i, 174, str(count), 22, colour, bold="yes"),
            text(98 + 160 * i, 173, name, 15, SOFT),
        ]
    parts += [
        text(48, 236, "Fix these first", 18, TITLE, bold="yes"),
        box(48, 250, 864, 78),
        text(74, 281, "1", 15, SOFT),
        text(100, 281, "Database in a public subnet", 16, TITLE, bold="yes"),
        text(500, 281, "▲ High · SEC-006 · main/Data/Subnets", 15, SOFT),
        text(74, 311, "2", 15, SOFT),
        text(100, 311, "No alarm when something breaks", 16, TITLE, bold="yes"),
        text(500, 311, "◆ Medium · OPS-001 · main/Data/Database", 15, SOFT),
        text(48, 370, "Where the findings are", 18, TITLE, bold="yes"),
        box(48, 384, 422, 84),
        text(74, 415, "By pillar", 16, TITLE, bold="yes"),
        text(74, 445, "Security: 1 high, 1 low", 15, SOFT),
        box(490, 384, 422, 84),
        text(516, 415, "By stack", 16, TITLE, bold="yes"),
        text(516, 445, "main/Data: 1 high, 1 medium", 15, SOFT),
        text(48, 510, "All findings", 18, TITLE, bold="yes"),
    ]
    for i, (title, colour) in enumerate(
        (
            ("Database in a public subnet", ORANGE),
            ("No alarm when something breaks", YELLOW),
            ("Database open to the whole network", GREY),
        )
    ):
        y = 524 + 46 * i
        parts += [
            box(48, y, 864, 38),
            f'<rect x="48" y="{y}" width="5" height="38" fill="{colour}"/>',
            text(74, y + 25, title, 16, TITLE, bold="yes"),
            text(886, y + 25, "open it for the details", 14, SOFT, anchor="end"),
        ]
    parts += [
        text(48, 700, "Not checked", 18, TITLE, bold="yes"),
        box(48, 714, 864, 42),
        text(74, 741, "Types without rules: AWS::CloudFormation::Stack", 15, SOFT),
    ]
    for (y, h), letter in zip(
        ((64, 138), (214, 122), (348, 128), (488, 178), (678, 86)), "ABCDE", strict=True
    ):
        parts.append(ring(34, y, 892, h, letter))
    return picture(960, 784, "The parts of the report, with letters A to E", parts)


def finding() -> str:
    """One finding of the report, with numbers on its parts."""
    parts = [
        box(24, 24, 912, 402),
        f'<rect x="24" y="24" width="5" height="402" fill="{ORANGE}"/>',
        text(52, 60, "▲", 17, ORANGE),
        text(80, 60, "Database in a public subnet", 19, TITLE, bold="yes"),
        text(80, 84, "High · SEC-006 · Security · main/Data/Subnets", 15, SOFT),
        text(52, 130, "Why it matters", 15, SOFT),
        text(190, 130, "In a public subnet, only the settings of the database keep the", 15),
        text(190, 152, "internet out: a public address and an open security group are …", 15),
        text(52, 198, "Location", 15, SOFT),
        text(52, 338, "Fix", 15, SOFT),
        text(190, 338, "Use only private subnets in the subnet group, in at least two …", 15),
        text(52, 384, "Example", 15, SOFT),
        text(190, 384, "SubnetIds: [!Ref PrivateSubnetA, !Ref PrivateSubnetB]", 15, mono="yes"),
    ]
    steps = (
        ("main/Data/Database uses main/Data/Subnets", "line 24 of nested/data.yaml"),
        ("main/Data/Subnets contains main/Network/SubnetA", "line 4 of nested/data.yaml"),
        ("main/Network/SubnetA uses route table main/Network/Routes", "line 25 of …/network.yaml"),
        ("main/Network/Routes has a route to an internet gateway", "line 24 of …/network.yaml"),
    )
    for i, (step, place) in enumerate(steps):
        parts += [
            text(190, 198 + 27 * i, step, 15),
            text(890, 198 + 27 * i, place, 13, SOFT, mono="yes", anchor="end"),
        ]
    for (y, h), number in zip(((36, 58), (108, 56), (176, 116), (316, 84)), "1234", strict=True):
        parts.append(ring(40, y, 866, h, number))
    return picture(960, 450, "One finding of the report, with four numbers", parts)


def severity() -> str:
    parts = [
        node(30, 56, 190, "The rule", "SEC-005 is high"),
        arrow([(222, 85), (268, 85)]),
        node(270, 56, 190, "Your exceptions", "none for SEC-005", GREEN),
        arrow([(462, 85), (508, 85)]),
        node(510, 56, 190, "The profile", "learner-lab: medium", GREEN),
        arrow([(702, 85), (748, 85)]),
        node(750, 56, 180, "In the report", "medium", YELLOW),
        text(125, 36, "sets the severity", 14, SOFT, anchor="middle"),
        text(365, 36, "may lower or accept it", 14, SOFT, anchor="middle"),
        text(605, 36, "may lower it", 14, SOFT, anchor="middle"),
        arrow([(365, 116), (365, 158), (748, 158)], SOFT, dashed=True),
        text(556, 148, "if one fits, the profile is skipped", 14, SOFT, anchor="middle"),
        text(840, 163, "your severity, or", 14, SOFT, anchor="middle"),
        text(840, 182, "listed as accepted", 14, SOFT, anchor="middle"),
    ]
    return picture(960, 204, "How the severity of a finding is decided", parts)


def scenarios() -> str:
    parts = [
        node(30, 101, 180, "shop.yaml", "one template"),
        arrow([(212, 120), (250, 120), (250, 65), (298, 65)]),
        arrow([(212, 140), (250, 140), (250, 195), (298, 195)]),
        node(300, 36, 250, "dev", "Env=dev: only the queue"),
        node(300, 166, 250, "prod", "Env=prod: queue and database"),
        arrow([(552, 65), (600, 65), (600, 120), (648, 120)]),
        arrow([(552, 195), (600, 195), (600, 140), (648, 140)]),
        box(650, 62, 280, 136, GREEN),
        text(672, 92, "One report", 17, TITLE, bold="yes"),
        text(672, 122, "◆ No alarm when", 15, YELLOW),
        text(690, 143, "something breaks", 15, YELLOW),
        text(672, 176, "Database, only in prod", 15, INK),
    ]
    return picture(960, 260, "Two scenarios of one template, joined in one report", parts)


def stacks() -> str:
    """The three ways that stacks connect, from examples/."""
    rows = (
        ("Nested stack", "main.yaml", "TemplateURL", "network.yaml", "found by itself", GREEN),
        ("Export", "data.yaml", "Fn::ImportValue", "network.yaml", "needs the stack's name", GREEN),
        ("By hand", "app.yaml", "DatabaseAddress", "data.yaml", "write it in stacks.yaml", YELLOW),
    )
    parts = []
    for i, (kind, left, link, right, how, colour) in enumerate(rows):
        y = 28 + 78 * i
        parts += [
            text(30, y + 27, kind, 17, TITLE, bold="yes"),
            text(30, y + 47, how, 14, colour),
            box(250, y, 170, 54),
            text(335, y + 33, left, 16, mono="yes", anchor="middle"),
            arrow([(434, y + 33), (716, y + 33)], colour, dashed=colour == YELLOW),
            text(575, y + 22, link, 15, SOFT, mono="yes", anchor="middle"),
            box(730, y, 200, 54),
            text(830, y + 33, right, 16, mono="yes", anchor="middle"),
        ]
    return picture(960, 266, "Three ways to connect stacks", parts)


def pipeline() -> str:
    """The steps of a review, for developers."""
    steps = (
        ("Read", "one template"),
        ("Join", "several stacks"),
        ("Resolve", "values and links"),
        ("Network", "public or private"),
        ("Rules", "facts, one by one"),
        ("Merge", "scenarios"),
        ("Judge", "exceptions, profile"),
        ("Report", "HTML, JSON, ..."),
    )
    parts = []
    for i, (name, what) in enumerate(steps):
        x, y = 30 + 232 * (i % 4), 30 + 110 * (i // 4)
        parts.append(node(x, y, 190, name, what, GREEN if name == "Rules" else LINE))
        if i % 4:
            parts.append(arrow([(x - 40, y + 29), (x - 2, y + 29)]))
    parts.append(arrow([(821, 90), (821, 114), (125, 114), (125, 138)]))
    return picture(960, 228, "The eight steps of a review", parts)


def render_all() -> dict[str, str]:
    return {
        "how-it-works.svg": how_it_works(),
        "terminal.svg": terminal(),
        "result.svg": terminal(numbered=True),
        "shop.svg": shop(),
        "report.svg": report(),
        "finding.svg": finding(),
        "severity.svg": severity(),
        "scenarios.svg": scenarios(),
        "stacks.svg": stacks(),
        "pipeline.svg": pipeline(),
    }


if __name__ == "__main__":
    for name, svg in render_all().items():
        (IMAGES / name).write_text(svg, encoding="utf-8")
