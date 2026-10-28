import SEAElkiesMonomialScale
import SEAFieldPowerWork

set_option autoImplicit false

/-! One selected monomial of the literal raw and generic field partials.
The two coefficient loops and two manual powers are each computed once.
Integer coefficients congruent to zero still incur all source work. -/
namespace Cryptopals.SEAElkiesMonomialWork

open SchoofCrtStepWork SEAFieldScalarWork

def core (reduced csharp : Bool) (p : Nat) (coefficient px py : Int) : Report :=
  if reduced then
    let scalar := normalize csharp p coefficient
    let product := SEAFieldScalarWork.compute csharp p .mul px py
    let weighted := SEAFieldScalarWork.compute csharp p .mul scalar product.value
    ⟨weighted.value,normalizeCost csharp p coefficient+product.work+weighted.work⟩
  else
    ⟨coefficient*px*py,charge coefficient px+charge (coefficient*px) py+2⟩

def coreBudget (reduced : Bool) (p coefficientBits : Nat) : Nat :=
  if reduced then normalizeBudget p coefficientBits+2*SEAFieldScalarWork.budget p p.size
  else 2*(2*(coefficientBits+2*p.size+1)+1)^2+2

theorem core_field (reduced csharp : Bool) (p : Nat) (positive : 0 < p) (coefficient px py : Int) :
    ((core reduced csharp p coefficient px py).value : ZMod p) =
      (coefficient : ZMod p)*(px : ZMod p)*(py : ZMod p) := by
  cases reduced
  · simp only [core,Bool.false_eq_true,ite_false,Int.cast_mul]
  · change ((SEAFieldScalarWork.compute csharp p .mul (normalize csharp p coefficient)
        (SEAFieldScalarWork.compute csharp p .mul px py).value).value : ZMod p) = _
    rw [SEAFieldScalarWork.result_field csharp p positive]
    simp only [raw,Int.cast_mul]
    rw [normalize_field csharp p positive,SEAFieldScalarWork.result_field csharp p positive]
    simp only [raw,Int.cast_mul]
    ring

theorem core_canonical (csharp : Bool) (p : Nat) (positive : 0 < p) (coefficient px py : Int) :
    0 ≤ (core true csharp p coefficient px py).value ∧ (core true csharp p coefficient px py).value < p :=
  result_canonical csharp p positive .mul _ _

theorem core_bits (reduced csharp : Bool) (p coefficientBits : Nat) (positive : 0 < p)
    (coefficient px py : Int) (bounded : coefficient.natAbs.size ≤ coefficientBits)
    (hx : px.natAbs.size ≤ p.size) (hy : py.natAbs.size ≤ p.size) :
    (core reduced csharp p coefficient px py).value.natAbs.size ≤ coefficientBits+2*p.size := by
  cases reduced
  · have first := signed_product_bits coefficient px coefficientBits p.size bounded hx
    have second := signed_product_bits (coefficient*px) py (coefficientBits+p.size) p.size first hy
    change (coefficient*px*py).natAbs.size ≤ _
    exact second.trans (by omega)
  · exact (canonical_bits _ p p.size (core_canonical csharp p positive coefficient px py) (Nat.le_refl _)).trans (by omega)

theorem core_complete_cost (reduced csharp : Bool) (p coefficientBits : Nat) (positive : 0 < p)
    (coefficient px py : Int) (bounded : coefficient.natAbs.size ≤ coefficientBits)
    (hx : 0 ≤ px ∧ px < p) (hy : 0 ≤ py ∧ py < p) :
    (core reduced csharp p coefficient px py).work ≤ coreBudget reduced p coefficientBits := by
  have xbits := canonical_bits px p p.size hx (Nat.le_refl _)
  have ybits := canonical_bits py p p.size hy (Nat.le_refl _)
  cases reduced
  · let cap := coefficientBits+2*p.size+1
    have cb : coefficient.natAbs.size ≤ cap := bounded.trans (by dsimp only [cap]; omega)
    have xb : px.natAbs.size ≤ cap := xbits.trans (by dsimp only [cap]; omega)
    have yb : py.natAbs.size ≤ cap := ybits.trans (by dsimp only [cap]; omega)
    have intermediate : (coefficient*px).natAbs.size ≤ cap :=
      (signed_product_bits coefficient px coefficientBits p.size bounded xbits).trans (by dsimp only [cap]; omega)
    have first := charge_bound coefficient px cap cb xb
    have second := charge_bound (coefficient*px) py cap intermediate yb
    change charge coefficient px+charge (coefficient*px) py+2 ≤ _
    simp only [coreBudget,Bool.false_eq_true,ite_false]
    dsimp only [cap] at first second
    omega
  · have cn := normalize_complete_cost csharp p coefficientBits positive coefficient bounded
    have product := SEAFieldScalarWork.complete_cost csharp p p.size positive .mul px py xbits ybits
    have weighted := SEAFieldScalarWork.complete_cost csharp p p.size positive .mul
      (normalize csharp p coefficient) (SEAFieldScalarWork.compute csharp p .mul px py).value
      (normalize_bits csharp p positive coefficient) (result_bits csharp p positive .mul px py)
    change normalizeCost csharp p coefficient+(SEAFieldScalarWork.compute csharp p .mul px py).work+
      (SEAFieldScalarWork.compute csharp p .mul (normalize csharp p coefficient)
        (SEAFieldScalarWork.compute csharp p .mul px py).value).work ≤ _
    simp only [coreBudget,ite_true]
    omega

def compute (reduced csharp : Bool) (p : Nat) (coefficient x y : Int) (i j dx dy : Nat) : Report :=
  let scaled := SEAElkiesMonomialScale.compute coefficient i j dx dy
  let px := SEAFieldPowerWork.compute csharp p x (i-dx)
  let py := SEAFieldPowerWork.compute csharp p y (j-dy)
  let done := core reduced csharp p scaled.value px.value py.value
  ⟨done.value,scaled.work+px.cost+py.cost+done.work+charge i dx+charge j dy+6⟩

def budget (reduced : Bool) (p coefficientBits xBits yBits rows columns dx dy : Nat) : Nat :=
  SEAElkiesMonomialScale.budget coefficientBits rows columns dx dy+
    SEAFieldPowerWork.budget p xBits rows.size+SEAFieldPowerWork.budget p yBits columns.size+
    coreBudget reduced p (SEAElkiesMonomialScale.height coefficientBits rows columns dx dy)+
    (2*rows.size+1)^2+(2*columns.size+1)^2+6

def sourceCompute (reduced csharp : Bool) (p : Nat) (coefficient x y : Int) (i j dx dy : Nat) : Report :=
  let scaled := SEAElkiesMonomialScale.compute coefficient i j dx dy
  let px := SEAFieldPowerWork.compute csharp p x (i-dx)
  if reduced then
    let py := SEAFieldPowerWork.compute csharp p y (j-dy)
    let product := SEAFieldScalarWork.compute csharp p .mul px.value py.value
    let scalar := normalize csharp p scaled.value
    let weighted := SEAFieldScalarWork.compute csharp p .mul scalar product.value
    ⟨weighted.value,scaled.work+px.cost+py.cost+product.work+normalizeCost csharp p scaled.value+
      weighted.work+charge i dx+charge j dy+6⟩
  else
    let intermediate := scaled.value*px.value
    let py := SEAFieldPowerWork.compute csharp p y (j-dy)
    ⟨intermediate*py.value,scaled.work+px.cost+charge scaled.value px.value+py.cost+
      charge intermediate py.value+2+charge i dx+charge j dy+6⟩

theorem source_refinement (reduced csharp : Bool) (p : Nat) (coefficient x y : Int) (i j dx dy : Nat) :
    sourceCompute reduced csharp p coefficient x y i j dx dy=compute reduced csharp p coefficient x y i j dx dy := by
  cases reduced <;> simp only [sourceCompute,compute,core,Bool.false_eq_true,ite_false,ite_true]
  all_goals (congr 1; ac_rfl)

theorem source_exponents (i j dx dy : Nat) (hx : dx ≤ i) (hy : dy ≤ j) :
    ((i-dx : Nat) : Int)=(i : Int)-dx ∧ ((j-dy : Nat) : Int)=(j : Int)-dy :=
  ⟨Int.natCast_sub hx,Int.natCast_sub hy⟩

theorem result_field (reduced csharp : Bool) (p : Nat) (positive : 0 < p)
    (coefficient x y : Int) (i j dx dy : Nat) :
    ((compute reduced csharp p coefficient x y i j dx dy).value : ZMod p) =
      (SEAElkiesMonomialScale.value coefficient i j dx dy : ZMod p)*
        (x : ZMod p)^(i-dx)*(y : ZMod p)^(j-dy) := by
  change ((core reduced csharp p (SEAElkiesMonomialScale.compute coefficient i j dx dy).value
    (SEAFieldPowerWork.compute csharp p x (i-dx)).value (SEAFieldPowerWork.compute csharp p y (j-dy)).value).value : ZMod p) = _
  rw [core_field reduced csharp p positive,SEAElkiesMonomialScale.value_erasure,
    SEAFieldPowerWork.compute_field csharp p positive,SEAFieldPowerWork.compute_field csharp p positive]

theorem result_canonical (csharp : Bool) (p : Nat) (positive : 0 < p)
    (coefficient x y : Int) (i j dx dy : Nat) :
    0 ≤ (compute true csharp p coefficient x y i j dx dy).value ∧
      (compute true csharp p coefficient x y i j dx dy).value < p :=
  core_canonical csharp p positive _ _ _

theorem result_bits (reduced csharp : Bool) (p coefficientBits rows columns dx dy i j : Nat)
    (positive : 0 < p) (coefficient x y : Int) (hi : i ≤ rows) (hj : j ≤ columns)
    (hx : dx ≤ rows) (hy : dy ≤ columns) (bounded : coefficient.natAbs.size ≤ coefficientBits) :
    (compute reduced csharp p coefficient x y i j dx dy).value.natAbs.size ≤
      SEAElkiesMonomialScale.height coefficientBits rows columns dx dy+2*p.size :=
  core_bits reduced csharp p _ positive _ _ _
    (SEAElkiesMonomialScale.value_bits coefficient i j dx dy rows columns coefficientBits hi hj hx hy bounded)
    (SEAFieldPowerWork.compute_bits csharp p positive x _) (SEAFieldPowerWork.compute_bits csharp p positive y _)

theorem complete_cost (reduced csharp : Bool) (p coefficientBits xBits yBits rows columns dx dy i j : Nat)
    (positive : 0 < p) (coefficient x y : Int) (hi : i ≤ rows) (hj : j ≤ columns)
    (hx : dx ≤ rows) (hy : dy ≤ columns) (bounded : coefficient.natAbs.size ≤ coefficientBits)
    (xb : x.natAbs.size ≤ xBits) (yb : y.natAbs.size ≤ yBits) :
    (compute reduced csharp p coefficient x y i j dx dy).work ≤
      budget reduced p coefficientBits xBits yBits rows columns dx dy := by
  have scaling := SEAElkiesMonomialScale.complete_cost coefficient i j dx dy rows columns coefficientBits hi hj hx hy bounded
  have sb := SEAElkiesMonomialScale.value_bits coefficient i j dx dy rows columns coefficientBits hi hj hx hy bounded
  have px := SEAFieldPowerWork.complete_cost csharp p xBits rows.size (i-dx) positive x xb
    (Nat.size_le_size ((Nat.sub_le _ _).trans hi))
  have py := SEAFieldPowerWork.complete_cost csharp p yBits columns.size (j-dy) positive y yb
    (Nat.size_le_size ((Nat.sub_le _ _).trans hj))
  have body := core_complete_cost reduced csharp p _ positive
    (SEAElkiesMonomialScale.compute coefficient i j dx dy).value
    (SEAFieldPowerWork.compute csharp p x (i-dx)).value (SEAFieldPowerWork.compute csharp p y (j-dy)).value sb
    (SEAFieldPowerWork.compute_canonical csharp p positive x (i-dx))
    (SEAFieldPowerWork.compute_canonical csharp p positive y (j-dy))
  have first := charge_bound i dx rows.size (by simpa only [Int.natAbs_natCast] using Nat.size_le_size hi)
    (by simpa only [Int.natAbs_natCast] using Nat.size_le_size hx)
  have second := charge_bound j dy columns.size (by simpa only [Int.natAbs_natCast] using Nat.size_le_size hj)
    (by simpa only [Int.natAbs_natCast] using Nat.size_le_size hy)
  change (SEAElkiesMonomialScale.compute coefficient i j dx dy).work+
    (SEAFieldPowerWork.compute csharp p x (i-dx)).cost+(SEAFieldPowerWork.compute csharp p y (j-dy)).cost+
    (core reduced csharp p (SEAElkiesMonomialScale.compute coefficient i j dx dy).value
      (SEAFieldPowerWork.compute csharp p x (i-dx)).value (SEAFieldPowerWork.compute csharp p y (j-dy)).value).work+
    charge i dx+charge j dy+6 ≤ _
  unfold budget
  omega

end Cryptopals.SEAElkiesMonomialWork
