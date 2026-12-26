"""The story's own drawings, made from the shapes in drawing.py. Every drawing stands on the point (0, 0)."""
from . import drawing as d


def shop():
    stripes = "".join(d.P(f"M{x} -150 H{x + 28} V-118 Q{x + 14} -102 {x} -118 Z", d.CORAL if i % 2 == 0 else d.WHITE, 5) for i, x in enumerate(range(-84, 84, 28)))
    return (d.R(-74, -132, 148, 132, 8, d.CREAM) + d.R(-60, -78, 44, 78, 6, d.BROWN) + d.R(0, -84, 60, 46, 6, "#8FD0F5") + d.face(30, -60, .62) + stripes
            + d.R(-58, -186, 116, 36, 10, d.SUN) + d.T(0, -159, "SHOP", 27, 800))


def leaves(points, size=17):
    return "".join(d.E(x, y, size, size * .66, d.GREEN if i % 3 else d.SUN, 4, rot=(-28, 24, 0)[i % 3]) for i, (x, y) in enumerate(points))


def tree(m="happy"):
    twigs = "M0 -70 Q-40 -96 -62 -128 M0 -70 Q40 -96 62 -128 M-40 -102 Q-30 -130 -26 -152 M40 -102 Q30 -130 26 -152 M0 -70 V-170"
    return (d.P(twigs, "none", 21) + d.P(twigs, "none", 11, d.BROWN) + d.P("M-24 0 Q-14 -40 -13 -76 H13 Q14 -40 24 0 Z", d.BROWN)
            + leaves([(-74, -134), (-52, -152), (-30, -168), (-10, -186), (12, -186), (32, -168), (54, -152), (74, -134)]) + d.face(0, -34, .52, m, False))


def photo():
    return d.R(-76, -160, 152, 160, 8, d.WHITE) + d.R(-62, -146, 124, 110, 4, "#CDEBFB", 5) + d.g(0, -40, .52, tree()) + d.T(0, -11, "today", 22, 600)


def tag():
    """A name tag on a twig: the small certificate."""
    return (d.P("M-86 -30 Q-20 -64 84 -44", "none", 19) + d.P("M-86 -30 Q-20 -64 84 -44", "none", 9, d.BROWN) + leaves([(-60, -56), (4, -72), (62, -64)], 19)
            + d.P("M0 -46 V-22", sw=5) + d.R(-50, -24, 100, 46, 9, d.SUN) + d.T(0, 8, "SHOP", 26, 800))


def guards(m="happy"):
    return d.g(-48, 0, .8, d.animal("dog", m, "guard")) + d.g(48, 0, .8, d.animal("cat", m, "guard"))


GUS = d.animal("bear", hat="det", shirt=d.TEAL)
OLIVE = d.animal("owl")
PIP = d.animal("mouse", shirt=d.BLUE)
ROCKY = d.animal("raccoon", "sneaky", pose="point")
