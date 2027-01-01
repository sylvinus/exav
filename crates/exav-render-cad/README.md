# exav-render-cad

DWG and DXF drawings and IFC, STEP, STL, OBJ, PLY, glTF and 3MF models into
GPU-ready geometry, in safe Rust. The drawing and model part of
[exav-render](../exav-render).

```rust,no_run
use exav_render_cad::dwg::Document;

let drawing = Document::parse(&std::fs::read("plan.dwg")?)?;
for layout in drawing.layouts() {
    println!("{}", layout.name);
}
let model_space = drawing.tessellate(None, None);
# let _ = model_space;
# Ok::<(), Box<dyn std::error::Error>>(())
```

Features, each the one of the same name of exav-render:

- `dwg`: DWG (AutoCAD 2.1 to 2018) and DXF (R12 to 2018).
- `ifc`, `step`, `stl`, `obj`, `ply`, `gltf`, `threemf`: models into the
  triangle batches of `mesh::Scene`.
- `cad-draw` (not a default): a layout of a drawing into pixels (`cad::draw`
  and `draw`).

All but `cad-draw` are defaults.

`#![forbid(unsafe_code)]`, as are exav-unpack's DXF and DWG readers. A damaged
or hostile file is an error or a partial result that says what was left out.

MIT. The NewStroke stroke font is CC0-1.0 (`fonts/`); see `NOTICE`.
