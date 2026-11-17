"""Prepare pure-math certificates from the independently generated public data."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
points = json.loads(Path(__file__).with_name('curve-family59-public-points.json').read_text(encoding='utf8'))['points']
lines = ['import CurveFamilyAdmission59', '', 'set_option autoImplicit false',
         'set_option Elab.async false', 'set_option maxRecDepth 100000',
         'set_option maxHeartbeats 0', '', 'namespace Cryptopals.CurvePointPrefixes59',
         'open CurveCounterFamily59 CurveFamilyAdmission59 CurveFamilyPlan59 CurveFamilyReadout59', '']
for data in points:
    label, x, y, total = (data[k] for k in ['label','x','y','cardinality'])
    lines += [f'def point{label} : Point {label} :=',
        f'  .some {x} {y} ((ConcreteCurve.curve {label}).equation_iff_nonsingular.mp',
        f'    (((ConcreteCurve.curve {label}).equation_iff {x} {y}).mpr (by decide +kernel)))', '']
    lines += [f'theorem canonical_lift_{label} : CanonicalPointSigns.pointLift field (-95051) {label} {x} = some point{label} := by',
        f'  have square : ({y} : ZMod field) * {y} = IntegerCurveCoordinates.polynomial',
        f'      (0 : ZMod field) (-95051) {label} {x} := by decide +kernel',
        f'  have smaller : ({y} : ZMod field).val ≤ (-({y} : ZMod field)).val := by decide +kernel',
        f'  have lifted := CurvePointAdmission59.lift_from_root_certificate field (-95051) {label}',
        f'    (by decide +kernel) {x} ({y} : ZMod field) square smaller',
        f'  have normalized : AffineCanonicalCoordinates.normalize field ({x} : Int) = {x} := by decide +kernel',
        f'  have ordinate : ({y} : ZMod field).val = {y} := by decide +kernel',
        '  rw [normalized, ordinate] at lifted',
        f'  unfold CanonicalPointSigns.pointLift',
        '  rw [lifted]',
        f'  simp only [Option.bind_some]',
        f'  have valid : (ConcreteCurve.curve {label}).Equation {x} {y} := by decide +kernel',
        f'  rw [dif_pos valid]',
        '  rfl', '']
    for order in data['orders']:
        lines += [f'theorem projection_nonzero_{label}_{order} : ({total // order} : Nat) • point{label} ≠ 0 := by',
                  '  decide +kernel', '']
        lines += [f'theorem source_bound_{label}_{order} : (source referenceCounts ({label},{order})).2 ≤ {x+1} := by',
            f'  have cardinality : Nat.card (Point {label}) = {total} :=',
            f'    selected_cardinality ({label},{order}) (by rw [reference_plan]; decide)',
            f'  have exactOrder := CurvePointAdmission59.projected_order_from_nonzero field (-95051) {label}',
            f'    {total} {order} point{label} cardinality (by norm_num) (by decide +kernel)',
            f'    projection_nonzero_{label}_{order}',
            f'  have accepted := CurvePointAdmission59.test_of_lift field (-95051) {label}',
            f'    {total} {order} {x} point{label} (by norm_num)',
            f'    (by simpa only [show {x} % field = {x} from by decide +kernel] using canonical_lift_{label}) exactOrder',
            f'  have bounded := CurvePointAdmission59.select_within_witness field (-95051) {label}',
            f'    {total} {order} field 0 {x} (({total} / {order}) • point{label})',
            f'    (by decide +kernel) (by simpa only [Nat.zero_add] using accepted)',
            '  exact bounded.choose_spec.2', '']
lines += ['theorem official_source_test_budget :',
          '    ((plan referenceCounts).map (fun query => (source referenceCounts query).2)).sum ≤ 32 := by']
for data in points:
    for order in data['orders']:
        lines += [f'  have bounded_{data["label"]}_{order} := source_bound_{data["label"]}_{order}']
lines += ['  rw [reference_plan]',
          '  simp only [List.map_cons, List.map_nil, List.sum_cons, List.sum_nil]', '  omega', '']
lines += ['end Cryptopals.CurvePointPrefixes59', '']
(ROOT/'lean/CurvePointPrefixes59.lean').write_text('\n'.join(lines), encoding='utf8')
print(json.dumps(dict(pureMathematics=True, written='lean/CurvePointPrefixes59.lean',
                     projectionCertificates=sum(len(data['orders']) for data in points),
                     note='Prepared source only; no proof acceptance until the Lean source pass.')))
