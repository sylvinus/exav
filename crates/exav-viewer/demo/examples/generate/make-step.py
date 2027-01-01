#!/usr/bin/env python3
"""Writes the demo's STEP example into ../files/step/, and exav-render's STEP
test files into its tests/fixtures/step/.

    python3 -I make-step.py [OUT_DIR [TEST_DIR]]

Output: CC0-1.0, a public domain dedication by the exav project. The shapes are
written here as STEP text, entity by entity, with no STEP library and no
outside model.

Needs: Python 3.

bracket.step (AP214): a plate with two holes, two pins of one product standing
in them, and a knob (a sub-assembly of a conical post and a ball), with colours.
"""
import math
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.join(HERE, "..", "files", "step")
TESTS = os.path.abspath(sys.argv[2]) if len(sys.argv) > 2 else os.path.join(
    HERE, "..", "..", "..", "..", "exav-render", "tests", "fixtures", "step")

Z = (0.0, 0.0, 1.0)
X = (1.0, 0.0, 0.0)


def real(v):
    s = f"{v:.10g}"
    if "e" in s:
        s = f"{v:.10f}"
    return s if "." in s else s + "."


def neg(v):
    return tuple(-c if c else 0.0 for c in v)


class Step:
    def __init__(self, inch=False, degree=False):
        self.lines = []
        self.context = self.make_context(inch, degree)
        app = self.add("APPLICATION_CONTEXT('core data for automotive mechanical design processes')")
        self.frame = self.add(f"PRODUCT_CONTEXT('',{app},'mechanical')")
        self.design = self.add(f"PRODUCT_DEFINITION_CONTEXT('part definition',{app},'design')")

    def add(self, body):
        self.lines.append(f"#{len(self.lines) + 1}={body};")
        return f"#{len(self.lines)}"

    def make_context(self, inch, degree):
        length = self.add("(LENGTH_UNIT()NAMED_UNIT(*)SI_UNIT(.MILLI.,.METRE.))")
        angle = self.add("(NAMED_UNIT(*)PLANE_ANGLE_UNIT()SI_UNIT($,.RADIAN.))")
        if inch:
            m = self.add(f"LENGTH_MEASURE_WITH_UNIT(LENGTH_MEASURE(25.4),{length})")
            d = self.add("DIMENSIONAL_EXPONENTS(1.,0.,0.,0.,0.,0.,0.)")
            length = self.add(f"(CONVERSION_BASED_UNIT('INCH',{m})LENGTH_UNIT()NAMED_UNIT({d}))")
        if degree:
            m = self.add(f"PLANE_ANGLE_MEASURE_WITH_UNIT(PLANE_ANGLE_MEASURE({real(math.pi / 180)}),{angle})")
            d = self.add("DIMENSIONAL_EXPONENTS(0.,0.,0.,0.,0.,0.,0.)")
            angle = self.add(f"(CONVERSION_BASED_UNIT('DEGREE',{m})NAMED_UNIT({d})PLANE_ANGLE_UNIT())")
        return self.add(
            "(GEOMETRIC_REPRESENTATION_CONTEXT(3)"
            f"GLOBAL_UNIT_ASSIGNED_CONTEXT(({length},{angle}))"
            "REPRESENTATION_CONTEXT('',''))")

    # -- geometry

    def point(self, p):
        return self.add(f"CARTESIAN_POINT('',({','.join(real(c) for c in p)}))")

    def direction(self, d):
        return self.add(f"DIRECTION('',({','.join(real(c) for c in d)}))")

    def axis(self, o, z=Z, x=X):
        if abs(sum(a * b for a, b in zip(z, x))) > 0.9:
            x = (0.0, 1.0, 0.0)
        return self.add(f"AXIS2_PLACEMENT_3D('',{self.point(o)},{self.direction(z)},{self.direction(x)})")

    def vertex(self, p):
        return (self.add(f"VERTEX_POINT('',{self.point(p)})"), p)

    def edge(self, a, b, curve):
        return self.add(f"EDGE_CURVE('',{a[0]},{b[0]},{curve},.T.)")

    def line_curve(self, a, b):
        d = [j - i for i, j in zip(a, b)]
        n = math.sqrt(sum(c * c for c in d))
        v = self.add(f"VECTOR('',{self.direction([c / n for c in d])},1.)")
        return self.add(f"LINE('',{self.point(a)},{v})")

    def line(self, a, b):
        return self.edge(a, b, self.line_curve(a[1], b[1]))

    def circle(self, center, radius):
        return self.add(f"CIRCLE('',{self.axis(center)},{real(radius)})")

    def ring(self, center, radius):
        """A whole circle about Z, as one edge from and to its point at angle 0."""
        v = self.vertex((center[0] + radius, center[1], center[2]))
        return self.edge(v, v, self.circle(center, radius)), v

    def loop(self, edges, outer=True):
        """Edges as (edge, forward)."""
        oriented = [self.add(f"ORIENTED_EDGE('',*,*,{e},{'.T.' if f else '.F.'})") for e, f in edges]
        loop = self.add(f"EDGE_LOOP('',({','.join(oriented)}))")
        return self.add(f"{'FACE_OUTER_BOUND' if outer else 'FACE_BOUND'}('',{loop},.T.)")

    def face(self, surface, bounds, same=True):
        return self.add(f"ADVANCED_FACE('',({','.join(bounds)}),{surface},{'.T.' if same else '.F.'})")

    def plane(self, o, normal):
        return self.add(f"PLANE('',{self.axis(o, normal)})")

    def solid(self, faces, name=""):
        shell = self.add(f"CLOSED_SHELL('',({','.join(faces)}))")
        return self.add(f"MANIFOLD_SOLID_BREP('{name}',{shell})")

    # -- shapes

    def prism(self, corners, height, holes=()):
        """A box whose base is `corners` (counterclockwise seen from above) from
        z = 0, with round holes through it, as (center, radius)."""
        n = len(corners)
        low = [self.vertex((x, y, 0.0)) for x, y in corners]
        high = [self.vertex((x, y, height)) for x, y in corners]
        bottom = [self.line(low[i], low[(i + 1) % n]) for i in range(n)]
        top = [self.line(high[i], high[(i + 1) % n]) for i in range(n)]
        up = [self.line(low[i], high[i]) for i in range(n)]
        faces = []
        for i in range(n):
            j = (i + 1) % n
            dx, dy = corners[j][0] - corners[i][0], corners[j][1] - corners[i][1]
            d = math.hypot(dx, dy)
            faces.append(self.face(
                self.plane(low[i][1], (dy / d, -dx / d, 0.0)),
                [self.loop([(bottom[i], True), (up[j], True), (top[i], False), (up[i], False)])]))
        under, over = [], []
        for (cx, cy), r in holes:
            a, av = self.ring((cx, cy, 0.0), r)
            b, bv = self.ring((cx, cy, height), r)
            seam = self.line(av, bv)
            faces.append(self.face(
                self.add(f"CYLINDRICAL_SURFACE('',{self.axis((cx, cy, 0.0))},{real(r)})"),
                [self.loop([(b, True), (seam, False), (a, False), (seam, True)])],
                same=False))
            under.append(self.loop([(a, True)], outer=False))
            over.append(self.loop([(b, False)], outer=False))
        faces.append(self.face(self.plane(low[0][1], neg(Z)),
                               [self.loop([(e, False) for e in reversed(bottom)])] + under))
        faces.append(self.face(self.plane(high[0][1], Z),
                               [self.loop([(e, True) for e in top])] + over))
        return faces

    def round_solid(self, base, top, height, surface):
        """A solid of revolution about Z from z = 0: `base` and `top` radii and
        the surface of its side, with its seam at angle 0."""
        a, av = self.ring((0.0, 0.0, 0.0), base)
        b, bv = self.ring((0.0, 0.0, height), top)
        seam = self.line(av, bv)
        return [
            self.face(surface, [self.loop([(a, True), (seam, True), (b, False), (seam, False)])]),
            self.face(self.plane((0.0, 0.0, 0.0), neg(Z)), [self.loop([(a, False)])]),
            self.face(self.plane((0.0, 0.0, height), Z), [self.loop([(b, True)])]),
        ]

    def cylinder(self, radius, height):
        surface = self.add(f"CYLINDRICAL_SURFACE('',{self.axis((0.0, 0.0, 0.0))},{real(radius)})")
        return self.round_solid(radius, radius, height, surface)

    def frustum(self, base, top, height, degree=False):
        angle = math.atan((base - top) / height)
        if degree:
            angle = math.degrees(angle)
        # A cone's radius grows along its axis: this one's points down.
        pos = self.axis((0.0, 0.0, height), neg(Z))
        surface = self.add(f"CONICAL_SURFACE('',{pos},{real(top)},{real(angle)})")
        return self.round_solid(base, top, height, surface)

    def whole(self, surface, at):
        """A face that is its whole surface: a sphere or a torus."""
        v = self.vertex(at)
        loop = self.add(f"VERTEX_LOOP('',{v[0]})")
        return [self.face(surface, [self.add(f"FACE_BOUND('',{loop},.T.)")])]

    def sphere(self, center, radius):
        surface = self.add(f"SPHERICAL_SURFACE('',{self.axis(center)},{real(radius)})")
        return self.whole(surface, (center[0], center[1], center[2] + radius))

    # -- colours, representations and products

    def colour(self, item, rgb):
        c = self.add(f"COLOUR_RGB('',{','.join(real(v) for v in rgb)})")
        f = self.add(f"FILL_AREA_STYLE_COLOUR('',{c})")
        f = self.add(f"FILL_AREA_STYLE('',({f}))")
        f = self.add(f"SURFACE_STYLE_FILL_AREA({f})")
        f = self.add(f"SURFACE_SIDE_STYLE('',({f}))")
        f = self.add(f"SURFACE_STYLE_USAGE(.BOTH.,{f})")
        f = self.add(f"PRESENTATION_STYLE_ASSIGNMENT(({f}))")
        self.add(f"STYLED_ITEM('',({f}),{item})")

    def representation(self, items, kind="ADVANCED_BREP_SHAPE_REPRESENTATION"):
        return self.add(f"{kind}('',({','.join(items)}),{self.context})")

    def product(self, name, rep):
        p = self.add(f"PRODUCT('{name}','{name}','',({self.frame}))")
        f = self.add(f"PRODUCT_DEFINITION_FORMATION('','',{p})")
        d = self.add(f"PRODUCT_DEFINITION('design','',{f},{self.design})")
        s = self.add(f"PRODUCT_DEFINITION_SHAPE('','',{d})")
        self.add(f"SHAPE_DEFINITION_REPRESENTATION({s},{rep})")
        return d, rep

    def assembly(self, name, children):
        """`children`: (product, origin, z axis, x axis) each."""
        origin = self.axis((0.0, 0.0, 0.0))
        places = [self.axis(o, z, x) for _, o, z, x in children]
        rep = self.representation([origin] + places, "SHAPE_REPRESENTATION")
        parent = self.product(name, rep)
        for i, ((child, *_), place) in enumerate(zip(children, places)):
            child_origin = self.axis((0.0, 0.0, 0.0))
            use = self.add(f"NEXT_ASSEMBLY_USAGE_OCCURRENCE('{i + 1}','','',{parent[0]},{child[0]},$)")
            shape = self.add(f"PRODUCT_DEFINITION_SHAPE('','',{use})")
            t = self.add(f"ITEM_DEFINED_TRANSFORMATION('','',{child_origin},{place})")
            rel = self.add(
                f"(REPRESENTATION_RELATIONSHIP('','',{child[1]},{rep})"
                f"REPRESENTATION_RELATIONSHIP_WITH_TRANSFORMATION({t})"
                "SHAPE_REPRESENTATION_RELATIONSHIP())")
            self.add(f"CONTEXT_DEPENDENT_SHAPE_REPRESENTATION({rel},{shape})")
        return parent

    def write(self, directory, name, schema="AUTOMOTIVE_DESIGN { 1 0 10303 214 1 1 1 1 }"):
        os.makedirs(directory, exist_ok=True)
        text = "\n".join([
            "ISO-10303-21;", "HEADER;",
            "FILE_DESCRIPTION(('exav example, CC0-1.0'),'2;1');",
            f"FILE_NAME('{name}','2026-01-01T00:00:00',(''),(''),'','make-step.py','');",
            f"FILE_SCHEMA(('{schema}'));", "ENDSEC;", "DATA;",
            *self.lines, "ENDSEC;", "END-ISO-10303-21;", ""])
        with open(os.path.join(directory, name), "w", encoding="ascii", newline="\n") as f:
            f.write(text)


def rect(w, d, x=0.0, y=0.0):
    return [(x, y), (x + w, y), (x + w, y + d), (x, y + d)]


def part(step, name, faces, rgb=None):
    solid = step.solid(faces, name)
    if rgb:
        step.colour(solid, rgb)
    return step.product(name, step.representation([step.axis((0.0, 0.0, 0.0)), solid]))


def bracket():
    s = Step()
    faces = s.prism(rect(60.0, 40.0), 5.0, holes=[((12.0, 20.0), 4.0), ((48.0, 20.0), 4.0)])
    # One face of the plate in a colour of its own.
    s.colour(faces[-1], (0.85, 0.75, 0.2))
    plate = part(s, "Plate", faces, (0.35, 0.45, 0.6))
    pin = part(s, "Pin", s.cylinder(3.8, 16.0), (0.75, 0.75, 0.78))
    post = part(s, "Post", s.frustum(8.0, 4.0, 10.0), (0.2, 0.55, 0.3))
    ball = part(s, "Ball", s.sphere((0.0, 0.0, 0.0), 6.0), (0.8, 0.25, 0.2))
    knob = s.assembly("Knob", [(post, (0.0, 0.0, 0.0), Z, X), (ball, (0.0, 0.0, 14.0), Z, X)])
    s.assembly("Bracket", [
        (plate, (0.0, 0.0, 0.0), Z, X),
        (pin, (12.0, 20.0, -3.0), Z, X),
        (pin, (48.0, 20.0, -3.0), Z, X),
        (knob, (30.0, 20.0, 5.0), Z, X),
    ])
    s.write(OUT, "bracket.step")
    s.write(TESTS, "bracket.step")


def shapes():
    """One solid of each surface the bracket has none of, and a shell with a
    window across the seam of its cylinder."""
    s = Step()
    parts = []

    ring = s.add(f"TOROIDAL_SURFACE('',{s.axis((0.0, 0.0, 0.0))},10.,3.)")
    parts.append(part(s, "Torus", s.whole(ring, (13.0, 0.0, 0.0))))

    # A frustum as a line turned about Z.
    profile = s.line_curve((5.0, 0.0, 0.0), (10.0, 0.0, 10.0))
    axis = s.add(f"AXIS1_PLACEMENT('',{s.point((0.0, 0.0, 0.0))},{s.direction(Z)})")
    turned = s.add(f"SURFACE_OF_REVOLUTION('',{profile},{axis})")
    parts.append(part(s, "Revolved", s.round_solid(5.0, 10.0, 10.0, turned)))

    # A half disc pushed 10 along Z.
    r, h = 10.0, 10.0
    a, b = s.vertex((r, 0.0, 0.0)), s.vertex((-r, 0.0, 0.0))
    c, d = s.vertex((r, 0.0, h)), s.vertex((-r, 0.0, h))
    half = s.circle((0.0, 0.0, 0.0), r)
    low, high = s.edge(a, b, half), s.edge(c, d, s.circle((0.0, 0.0, h), r))
    across_low, across_high = s.line(a, b), s.line(c, d)
    right, left = s.line(a, c), s.line(b, d)
    vector = s.add(f"VECTOR('',{s.direction(Z)},1.)")
    swept = s.add(f"SURFACE_OF_LINEAR_EXTRUSION('',{half},{vector})")
    parts.append(part(s, "Extruded", [
        s.face(swept, [s.loop([(low, True), (left, True), (high, False), (right, False)])]),
        s.face(s.plane(a[1], (0.0, -1.0, 0.0)),
               [s.loop([(across_low, False), (right, True), (across_high, True), (left, False)])]),
        s.face(s.plane(a[1], neg(Z)), [s.loop([(low, False), (across_low, True)])]),
        s.face(s.plane(c[1], Z), [s.loop([(high, True), (across_high, False)])]),
    ]))

    # A box 20 by 20 by 5 whose top is a B-spline raised in the middle.
    faces = s.prism(rect(20.0, 20.0), 5.0)
    top = faces.pop()
    grid = [[s.point((10.0 * i, 10.0 * j, 14.0 if i == j == 1 else 5.0)) for j in range(3)] for i in range(3)]
    rows = ",".join("(" + ",".join(row) + ")" for row in grid)
    bump = s.add(
        f"B_SPLINE_SURFACE_WITH_KNOTS('',2,2,({rows}),.UNSPECIFIED.,.F.,.F.,.F.,"
        "(3,3),(3,3),(0.,1.),(0.,1.),.UNSPECIFIED.)")
    # The same bounds as the flat top, on the new surface.
    number = int(top[1:]) - 1
    bounds = s.lines[number].split("ADVANCED_FACE('',(")[1].split(")")[0].split(",")
    faces.append(s.face(bump, bounds))
    s.lines[number] = f"#{number + 1}=CARTESIAN_POINT('',(0.,0.,0.));"
    parts.append(part(s, "Spline", faces))

    # A cylinder, radius 10 and height 20, with a window 60 degrees wide and
    # 10 high across its seam.
    r = 10.0
    low, _ = s.ring((0.0, 0.0, 0.0), r)
    high, _ = s.ring((0.0, 0.0, 20.0), r)
    c, q = math.cos(math.pi / 6) * r, math.sin(math.pi / 6) * r
    a, b = s.vertex((c, -q, 5.0)), s.vertex((c, q, 5.0))
    d, e = s.vertex((c, -q, 15.0)), s.vertex((c, q, 15.0))
    under, over = s.edge(a, b, s.circle((0.0, 0.0, 5.0), r)), s.edge(d, e, s.circle((0.0, 0.0, 15.0), r))
    first, second = s.line(a, d), s.line(b, e)
    face = s.face(
        s.add(f"CYLINDRICAL_SURFACE('',{s.axis((0.0, 0.0, 0.0))},{real(r)})"),
        [s.loop([(low, True)]), s.loop([(high, False)], outer=False),
         s.loop([(first, True), (over, True), (second, False), (under, False)], outer=False)])
    shell = s.add(f"OPEN_SHELL('',({face}))")
    model = s.add(f"SHELL_BASED_SURFACE_MODEL('',({shell}))")
    parts.append(s.product("Window", s.representation([model], "MANIFOLD_SURFACE_SHAPE_REPRESENTATION")))

    s.assembly("Shapes", [(p, (40.0 * i, 0.0, 0.0), Z, X) for i, p in enumerate(parts)])
    s.write(TESTS, "shapes.step")


def inches():
    """A box of 1 by 2 by 3 inches, and a cone whose angle is in degrees."""
    s = Step(inch=True, degree=True)
    box = part(s, "Box", s.prism(rect(1.0, 2.0), 3.0))
    cone = part(s, "Cone", s.frustum(2.0, 1.0, 1.0, degree=True))
    s.assembly("Inches", [(box, (0.0, 0.0, 0.0), Z, X), (cone, (5.0, 0.0, 0.0), Z, X)])
    s.write(TESTS, "inches.step", "CONFIG_CONTROL_DESIGN")


def mapped():
    """A cylinder shown twice by mapped items, the second on its side."""
    s = Step()
    origin = s.axis((0.0, 0.0, 0.0))
    solid = s.solid(s.cylinder(2.0, 10.0))
    rep = s.representation([origin, solid])
    source = s.add(f"REPRESENTATION_MAP({origin},{rep})")
    places = [s.axis((0.0, 0.0, 0.0)), s.axis((20.0, 0.0, 0.0), X)]
    items = [s.add(f"MAPPED_ITEM('',{source},{p})") for p in places]
    s.colour(items[1], (1.0, 0.0, 0.0))
    s.product("Twice", s.representation(items, "SHAPE_REPRESENTATION"))
    s.write(TESTS, "mapped.step", "AP242_MANAGED_MODEL_BASED_3D_ENGINEERING_MIM_LF")


bracket()
shapes()
inches()
mapped()
