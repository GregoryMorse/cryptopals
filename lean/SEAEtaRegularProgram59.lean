import SEAEtaRationalDirection59
import SEAEtaRegularFourth59

set_option autoImplicit false
set_option maxHeartbeats 2000000

/-! The regular target as a finite rational program. A single forward
derivative supplies its signed sixth weight, including exceptional dj=0.
All atoms are generated coefficient polynomials; no analytic values are
embedded in the program. -/
namespace Cryptopals.SEAEtaRegularProgram59

open MvPolynomial
open SEAEtaRationalExpression59 SEAElkiesRationalKernel59 SEAEtaRationalPolynomial59
open SEAElkiesRationalGuards59
open SEAEtaRationalDirection59

variable {A : Type*} [CommRing A]

local notation "J" => (j (A := A))
local notation "G" => (eta (A := A))
local notation "N" => (natural (R := Ring (A := A)))

noncomputable def four : Expr (Ring (A := A)) := J/(J-N 1728)

local notation "T" => (four (A := A))

noncomputable def dg (P : MvPolynomial (Fin 2) A) : Expr (Ring (A := A)) := G*partialAt lift P G J 1 0
noncomputable def dj (P : MvPolynomial (Fin 2) A) : Expr (Ring (A := A)) := J*partialAt lift P G J 0 1

noncomputable def h (P : MvPolynomial (Fin 2) A) (s : Nat) : Expr (Ring (A := A)) :=
  -N 12*T*dj P/(N s*T*dg P)

noncomputable def etaDot (P : MvPolynomial (Fin 2) A) (s : Nat) : Expr (Ring (A := A)) :=
  -N s/N 12*h P s*G

noncomputable def dgDot (P : MvPolynomial (Fin 2) A) (s : Nat) : Expr (Ring (A := A)) :=
  etaDot P s*partialAt lift P G J 1 0+
    G*(etaDot P s*partialAt lift P G J 2 0+(-J)*partialAt lift P G J 1 1)

noncomputable def djDot (P : MvPolynomial (Fin 2) A) (s : Nat) : Expr (Ring (A := A)) :=
  (-J)*partialAt lift P G J 0 1+
    J*((-J)*partialAt lift P G J 0 2+etaDot P s*partialAt lift P G J 1 1)

noncomputable def serreH (P : MvPolynomial (Fin 2) A) (s : Nat) : Expr (Ring (A := A)) :=
  -N 12/N s*((-T/N 2+power T 2/(N 3*power T 2))*dj P/dg P+
    T/T*(djDot P s*dg P-dj P*dgDot P s)/power (dg P) 2)

noncomputable def fourth (P : MvPolynomial (Fin 2) A) (ell s : Nat) : Expr (Ring (A := A)) :=
  (T+power (h P s) 2+N 12*serreH P s)/power (N ell) 2

noncomputable def fourthDot (P : MvPolynomial (Fin 2) A) (ell s : Nat) : Expr (Ring (A := A)) :=
  SEAFieldJet59.tangentExpression (direction (etaDot P s) (-J)) (fourth P ell s)

noncomputable def sixth (P : MvPolynomial (Fin 2) A) (ell s : Nat) : Expr (Ring (A := A)) :=
  ((N 3*T-N 2-h P s)*fourth P ell s-N 3*fourthDot P ell s)/N ell

noncomputable def targetA (P : MvPolynomial (Fin 2) A) (ell s : Nat) : Expr (Ring (A := A)) :=
  -N 3*power (N ell) 4*fourth P ell s

noncomputable def targetB (P : MvPolynomial (Fin 2) A) (ell s : Nat) : Expr (Ring (A := A)) :=
  -N 2*power (N ell) 6*sixth P ell s

noncomputable def coordinateSum (P : MvPolynomial (Fin 2) A) (ell s : Nat) : Expr (Ring (A := A)) :=
  -N ell*h P s/N 2

theorem value_four {F : Type*} [Field F] (c : A →+* F) (x y : F) :
    value (evaluation c x y) four=y/(y-1728) := by
  obtain ⟨hx,hy⟩ := argument_values c x y
  simp [four,hy]

theorem value_h {F : Type*} [Field F] (c : A →+* F) (x y : F)
    (P : MvPolynomial (Fin 2) A) (s : Nat) :
    value (evaluation c x y) (h P s)=
      SEAEtaRegularFourth59.difference (value (evaluation c x y) four)
        (value (evaluation c x y) four) s (value (evaluation c x y) (dg P))
        (value (evaluation c x y) (dj P)) := by
  simp [h,SEAEtaRegularFourth59.difference]

theorem value_fourth {F : Type*} [Field F] (c : A →+* F) (x y : F)
    (P : MvPolynomial (Fin 2) A) (ell s : Nat) :
    value (evaluation c x y) (fourth P ell s)=
      SEAEtaRegularFourth59.fourth (value (evaluation c x y) four)
        (value (evaluation c x y) four) s (value (evaluation c x y) (dg P))
        (value (evaluation c x y) (dj P)) (value (evaluation c x y) (dgDot P s))
        (value (evaluation c x y) (djDot P s)) ell := by
  simp only [fourth,SEAEtaRegularFourth59.fourth,value_div,value_add,value_mul,value_power,
    value_natural,value_h]
  congr 2
  simp [serreH,SEAEtaRegularFourth59.serreDifference,value_power]

theorem fourth_derivative (c : A →+* Complex) (x y : Complex → Complex) (z kappa : Complex)
    (P : MvPolynomial (Fin 2) A) (ell s : Nat)
    (hx : DifferentiableAt Complex x z) (hy : DifferentiableAt Complex y z)
    (xDot : kappa*deriv x z=value (evaluation c (x z) (y z)) (etaDot P s))
    (yDot : kappa*deriv y z=value (evaluation c (x z) (y z)) (-j))
    (etaGood : Good (evaluation c (x z) (y z)) (etaDot P s))
    (sourceGood : Good (evaluation c (x z) (y z)) (fourth P ell s)) :
    Good (evaluation c (x z) (y z)) (fourthDot P ell s) ∧
      kappa*deriv (fun w => value (evaluation c (x w) (y w)) (fourth P ell s)) z=
        value (evaluation c (x z) (y z)) (fourthDot P ell s) :=
  expression_derivative c x y z kappa _ _ hx hy xDot yDot etaGood
    ((good_neg _ _).mpr (good_atom _ _)) _ sourceGood

end Cryptopals.SEAEtaRegularProgram59
