import SEAEtaRationalExpression59
import SEAElkiesHostTargetCells

set_option autoImplicit false
set_option maxHeartbeats 1000000

/-! The actual finite ODE, logarithm, exponential and descending kernel
extraction as denominator-aware rational-expression syntax. Evaluation
recovers the existing source models over every field; compilation then
provides polynomial numerators, denominators and all inverse guards. -/
namespace Cryptopals.SEAElkiesRationalKernel59

open SEAEtaRationalExpression59 SEAEtaPhase SEAEtaPowerStreams
open SEAEtaJTriangular SEAEtaJExtraction SEAElkiesOdeArrayModel
open SEAElkiesKernelSeriesExtraction SEAElkiesHostTargetCells

variable {R F : Type*} [CommRing R] [Field F]

abbrev Expr (R : Type*) := Expression R

instance : HAdd (Expr R) (Expr R) (Expr R) := ⟨Expression.add⟩
instance : HMul (Expr R) (Expr R) (Expr R) := ⟨Expression.mul⟩
instance : Neg (Expr R) := ⟨Expression.neg⟩
instance : Inv (Expr R) := ⟨Expression.inv⟩
instance : Sub (Expr R) := ⟨fun a b => a + -b⟩
instance : Div (Expr R) := ⟨fun a b => a*b⁻¹⟩
instance (n : ℕ) : OfNat (Expr R) n := ⟨Expression.atom (n : R)⟩

@[simp] theorem value_add (f : R →+* F) (a b : Expr R) : value f (a+b) = value f a+value f b := rfl
@[simp] theorem value_mul (f : R →+* F) (a b : Expr R) : value f (a*b) = value f a*value f b := rfl
@[simp] theorem value_neg (f : R →+* F) (a : Expr R) : value f (-a) = -value f a := rfl
@[simp] theorem value_inv (f : R →+* F) (a : Expr R) : value f a⁻¹ = (value f a)⁻¹ := rfl
@[simp] theorem value_sub (f : R →+* F) (a b : Expr R) : value f (a-b) = value f a-value f b := by
  change value f a + -value f b = _
  rw [sub_eq_add_neg]
@[simp] theorem value_div (f : R →+* F) (a b : Expr R) : value f (a/b) = value f a/value f b := by
  change value f a*(value f b)⁻¹ = _
  rw [div_eq_mul_inv]
@[simp] theorem value_zero (f : R →+* F) : value f (0 : Expr R) = 0 := by
  change f ((0 : ℕ) : R) = 0
  simp
@[simp] theorem value_one (f : R →+* F) : value f (1 : Expr R) = 1 := by
  change f ((1 : ℕ) : R) = 1
  simp
@[simp] theorem value_ite (f : R →+* F) (condition : Prop) [Decidable condition]
    (a b : Expr R) :
    value f (if condition then a else b) = if condition then value f a else value f b := by
  split_ifs <;> rfl
@[simp] theorem value_numeral (f : R →+* F) (n : ℕ) :
    value f (Expression.atom (n : R)) = (n : F) := map_natCast f n

def natural (n : ℕ) : Expr R := Expression.atom (n : R)

@[simp] theorem value_natural (f : R →+* F) (n : ℕ) : value f (natural n) = (n : F) := map_natCast f n

def sumRange : ℕ → (ℕ → Expr R) → Expr R
  | 0, _ => 0
  | n+1, term => sumRange n term+term n

theorem value_sum_range (f : R →+* F) (n : ℕ) (term : ℕ → Expr R) :
    value f (sumRange n term) = ∑ k ∈ Finset.range n, value f (term k) := by
  induction n with
  | zero => simp [sumRange]
  | succ n ih => simp [sumRange, ih, Finset.sum_range_succ]

def odeNext (u : ℕ → Expr R) (a b : Expr R) (n : ℕ) : Expr R :=
  (sumRange (n-1) (fun i =>
      (natural (R := R) (i+1)-1)*u (i+1)*(natural (R := R) (n-(i+1))-1)*u (n-(i+1))) -
    sumRange (n+1) (fun i => sumRange (n-i+1) (fun j => u i*u j*u (n-i-j))) -
    a*u (n-2) - (if n=3 then b else 0)) / natural (R := R) (2*n+1)

def odeRows (a b : Expr R) : ℕ → ℕ → Expr R
  | 0 => fun k => if k=0 then 1 else 0
  | m+1 => let u := odeRows a b m; Function.update u (m+2) (odeNext u a b (m+2))

theorem value_ode_next (f : R →+* F) (u : ℕ → Expr R) (a b : Expr R) (n : ℕ) :
    value f (odeNext u a b n) = hostNext (fun k => value f (u k)) (value f a) (value f b) n := by
  simp only [odeNext, hostNext, value_div, value_sub, value_mul, value_sum_range,
    value_natural, value_one, value_zero, value_ite, div_eq_mul_inv]

theorem value_ode_rows (f : R →+* F) (a b : Expr R) (m n : ℕ) :
    value f (odeRows a b m n) = hostRows (value f a) (value f b) m n := by
  induction m generalizing n with
  | zero => simp [odeRows, hostRows]
  | succ m ih =>
    rw [odeRows, hostRows, Function.update_apply, Function.update_apply]
    split_ifs with same
    · rw [value_ode_next]
      have cells : (fun k => value f (odeRows a b m k)) = hostRows (value f a) (value f b) m := funext ih
      rw [cells]
    · exact ih n

def curveCell (a b : Expr R) (d k : ℕ) : Expr R := odeRows a b (d-1) (k+1)

theorem value_curve_cell (f : R →+* F) (a b : Expr R) (d k : ℕ) :
    value f (curveCell a b d k) = hostCurveCoefficient (value f a) (value f b) d k :=
  value_ode_rows f a b (d-1) (k+1)

def logarithm (ell : ℕ) (coordinateSum : Expr R) (source target : ℕ → Expr R) : ℕ → Expr R
  | 0 => 0
  | 1 => -coordinateSum
  | k+2 => (natural (R := R) ell*source (k+1)-target (k+1))/natural (R := R) ((2*(k+1)+1)*(2*(k+1)+2))

theorem value_logarithm (f : R →+* F) (ell n : ℕ) (coordinateSum : Expr R)
    (source target : ℕ → Expr R) :
    value f (logarithm ell coordinateSum source target n) =
      elkiesLogarithm ell (value f coordinateSum)
        (fun k => value f (source k)) (fun k => value f (target k)) n := by
  cases n with
  | zero => simp [logarithm, elkiesLogarithm]
  | succ n => cases n <;> simp only [logarithm, elkiesLogarithm, value_div,
      value_sub, value_mul, value_natural, value_neg]

def exponential (log : ℕ → Expr R) : ℕ → Expr R
  | 0 => 1
  | n+1 => sumRange (n+1) (fun k => natural (R := R) (k+1)*log (k+1)*exponential log (n-k))/natural (R := R) (n+1)
termination_by n => n
decreasing_by omega

theorem value_exponential (f : R →+* F) (log : ℕ → Expr R) (n : ℕ) :
    value f (exponential log n) = expStream (fun k => value f (log k)) n := by
  induction n using Nat.strong_induction_on with
  | h n earlier =>
    cases n with
    | zero => simp [exponential, exp_stream_constant]
    | succ n =>
      rw [exponential, value_div, value_sum_range, value_natural, exp_stream_source_recurrence]
      congr 1
      apply Finset.sum_congr rfl
      intro k member
      simp only [value_mul, value_natural]
      rw [earlier (n-k) (by omega)]

def powerStreamExpr (unit : ℕ → Expr R) : ℕ → ℕ → Expr R
  | 0, n => if n=0 then 1 else 0
  | i+1, n => sumRange (n+1) (fun k => powerStreamExpr unit i k*unit (n-k))

theorem value_power_stream (f : R →+* F) (unit : ℕ → Expr R) (i n : ℕ) :
    value f (powerStreamExpr unit i n) = powerStream (fun k => value f (unit k)) i n := by
  induction i generalizing n with
  | zero => simp [powerStreamExpr, powerStream, oneStream]
  | succ i ih =>
    simp only [powerStreamExpr, value_sum_range, value_mul, powerStream, convolutionCoefficient]
    apply Finset.sum_congr rfl
    intro k _
    rw [ih k]

def normalizedCell (unit coefficients : ℕ → Expr R) (d n : ℕ) : Expr R :=
  sumRange (n+1) (fun k => coefficients k*powerStreamExpr unit (d-k) (n-k))

theorem value_normalized_cell (f : R →+* F) (unit coefficients : ℕ → Expr R) (d n : ℕ) :
    value f (normalizedCell unit coefficients d n) =
      normalizedPolynomialCell (fun k => value f (unit k)) (fun k => value f (coefficients k)) d n := by
  simp only [normalizedCell, value_sum_range, value_mul, value_power_stream, normalizedPolynomialCell]

def extraction (unit target : ℕ → Expr R) (d : ℕ) : ℕ → ℕ → Expr R
  | 0 => fun _ => 0
  | n+1 => Function.update (extraction unit target d n) n
      (target n-normalizedCell unit (extraction unit target d n) d n)

theorem value_extraction (f : R →+* F) (unit target : ℕ → Expr R) (d steps n : ℕ) :
    value f (extraction unit target d steps n) =
      extractedPrefix (fun k => value f (unit k)) (fun k => value f (target k)) d steps n := by
  induction steps generalizing n with
  | zero => simp [extraction, extractedPrefix]
  | succ steps ih =>
    rw [extraction, extractedPrefix, Function.update_apply, Function.update_apply]
    split_ifs with same
    · rw [value_sub, value_normalized_cell]
      have cells : (fun k => value f (extraction unit target d steps k)) =
          extractedPrefix (fun k => value f (unit k)) (fun k => value f (target k)) d steps := funext ih
      rw [cells]
    · exact ih n

def unitStream (source : ℕ → Expr R) : ℕ → Expr R
  | 0 => 1
  | 1 => 0
  | k+2 => source (k+1)

theorem value_unit_stream (f : R →+* F) (source : ℕ → Expr R) (n : ℕ) :
    value f (unitStream source n) = wpUnit (fun k => value f (source k)) n := by
  cases n with
  | zero => simp [unitStream, wpUnit]
  | succ n => cases n <;> simp [unitStream, wpUnit]

def kernelCell (ell d degree : ℕ) (coordinateSum : Expr R)
    (source target : ℕ → Expr R) : Expr R :=
  if degree ≤ d then
    extraction (unitStream source) (exponential (logarithm ell coordinateSum source target))
      d (d+1) (d-degree)
  else 0

/-- Every coefficient read from the compiled expression is exactly the
source's logarithm/exponential/descending-extraction output. No geometric
kernel or desired coefficient is supplied as an input. -/
theorem value_kernel_cell (f : R →+* F) (ell d degree : ℕ) (coordinateSum : Expr R)
    (source target : ℕ → Expr R) :
    value f (kernelCell ell d degree coordinateSum source target) =
      kernelCoefficient (fun k => value f (source k))
        (elkiesLogarithm ell (value f coordinateSum)
          (fun k => value f (source k)) (fun k => value f (target k))) d degree := by
  rw [kernelCell, value_ite]
  by_cases within : degree ≤ d
  · rw [ite_eq_left within, value_extraction]
    have units : (fun k => value f (unitStream source k)) = wpUnit (fun k => value f (source k)) :=
      funext (value_unit_stream f source)
    have logarithms : (fun k => value f (logarithm ell coordinateSum source target k)) =
        elkiesLogarithm ell (value f coordinateSum) (fun k => value f (source k))
          (fun k => value f (target k)) := funext (fun k => value_logarithm f ell k coordinateSum source target)
    have powers : (fun k => value f (exponential (logarithm ell coordinateSum source target) k)) =
        expStream (elkiesLogarithm ell (value f coordinateSum) (fun k => value f (source k))
          (fun k => value f (target k))) := by
      funext k
      rw [value_exponential, logarithms]
    rw [units, powers]
    simp only [kernelCoefficient, ite_eq_left within, extracted]
  · simp [kernelCoefficient, within]

end Cryptopals.SEAElkiesRationalKernel59
