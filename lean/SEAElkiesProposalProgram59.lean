import SEAEtaRationalPolynomial59

set_option autoImplicit false
set_option maxHeartbeats 1000000

/-! The literal generic eta-to-isogenous-curve arithmetic in both hosts,
interpreted either in a field or as guarded rational-expression syntax.
The dj=0/square-root branch is separate; no completion assertion about
that exceptional branch is made here. -/
namespace Cryptopals.SEAElkiesProposalProgram59

open SEAEtaRationalExpression59 SEAElkiesRationalKernel59 SEAEtaRationalPolynomial59

structure Arithmetic (T : Type*) where
  natural : ℕ → T
  add : T → T → T
  sub : T → T → T
  mul : T → T → T
  div : T → T → T
  neg : T → T
  power : T → ℕ → T
  modularPartial : T → T → ℕ → ℕ → T

structure Proposal (T : Type*) where
  a : T
  b : T
  coordinateSum : T

def Proposal.map {T U : Type*} (f : T → U) (p : Proposal T) : Proposal U :=
  ⟨f p.a,f p.b,f p.coordinateSum⟩

/-- Exact generic branch: both weighted partial derivatives, the two
derivative chains, the reciprocal root and the signed sixth-weight target.
In particular the dual derivative has its extra level divisor. -/
def genericProposal {T : Type*} (ops : Arithmetic T) (ell s : ℕ) (a b g : T) : Proposal T :=
  let e4 := ops.div (ops.neg a) (ops.natural 3)
  let e6 := ops.div (ops.neg b) (ops.natural 2)
  let delta := ops.div (ops.sub (ops.power e4 3) (ops.power e6 2)) (ops.natural 1728)
  let j := ops.div (ops.power e4 3) delta
  let eg := ops.modularPartial g j 1 0
  let ej := ops.modularPartial g j 0 1
  let exy := ops.modularPartial g j 1 1
  let dg := ops.mul g eg
  let dj := ops.mul j ej
  let deltaL := ops.div (ops.mul delta (ops.power g (12/s))) (ops.power (ops.natural ell) 12)
  let e2 := ops.div (ops.mul (ops.mul (ops.neg (ops.natural 12)) e6) dj)
    (ops.mul (ops.mul (ops.natural s) e4) dg)
  let gDot := ops.mul (ops.mul (ops.div (ops.neg (ops.natural s)) (ops.natural 12)) e2) g
  let jDot := ops.div (ops.mul (ops.mul (ops.neg e4) e4) e6) delta
  let e0 := ops.div e6 (ops.mul e4 e2)
  let dgDot := ops.add (ops.mul gDot eg)
    (ops.mul g (ops.add (ops.mul gDot (ops.modularPartial g j 2 0)) (ops.mul jDot exy)))
  let djDot := ops.add (ops.mul jDot ej)
    (ops.mul j (ops.add (ops.mul jDot (ops.modularPartial g j 0 2)) (ops.mul gDot exy)))
  let e0Dot := ops.div (ops.sub (ops.div (ops.mul (ops.neg (ops.natural s)) dgDot) (ops.natural 12))
    (ops.mul e0 djDot)) dj
  let e4L := ops.div
    (ops.add (ops.sub e4 (ops.mul e2
      (ops.sub
        (ops.add (ops.div (ops.mul (ops.natural 12) e0Dot) e0)
          (ops.div (ops.mul (ops.mul (ops.natural 6) e4) e4) e6))
        (ops.div (ops.mul (ops.natural 4) e6) e4)))) (ops.mul e2 e2))
    (ops.mul (ops.natural ell) (ops.natural ell))
  let jL := ops.div (ops.power e4L 3) deltaL
  let f := ops.div (ops.power (ops.natural ell) s) g
  let fDot := ops.div (ops.mul (ops.mul (ops.natural s) e2) f) (ops.natural 12)
  let jLDot := ops.div (ops.mul (ops.neg fDot) (ops.modularPartial f jL 1 0))
    (ops.mul (ops.natural ell) (ops.modularPartial f jL 0 1))
  let e6L := ops.div (ops.mul (ops.neg e4L) jLDot) jL
  ⟨ops.mul (ops.mul (ops.neg (ops.natural 3)) (ops.power (ops.natural ell) 4)) e4L,
   ops.mul (ops.mul (ops.neg (ops.natural 2)) (ops.power (ops.natural ell) 6)) e6L,
   ops.div (ops.mul (ops.neg (ops.natural ell)) e2) (ops.natural 2)⟩

structure Preserves {T U : Type*} (source : Arithmetic T) (target : Arithmetic U) (f : T → U) : Prop where
  natural : ∀ n, f (source.natural n) = target.natural n
  add : ∀ a b, f (source.add a b) = target.add (f a) (f b)
  sub : ∀ a b, f (source.sub a b) = target.sub (f a) (f b)
  mul : ∀ a b, f (source.mul a b) = target.mul (f a) (f b)
  div : ∀ a b, f (source.div a b) = target.div (f a) (f b)
  neg : ∀ a, f (source.neg a) = target.neg (f a)
  power : ∀ a n, f (source.power a n) = target.power (f a) n
  modularPartial : ∀ a b dx dy, f (source.modularPartial a b dx dy) = target.modularPartial (f a) (f b) dx dy

theorem generic_proposal_map {T U : Type*} (source : Arithmetic T) (target : Arithmetic U)
    (f : T → U) (preserves : Preserves source target f) (ell s : ℕ) (a b g : T) :
    (genericProposal source ell s a b g).map f = genericProposal target ell s (f a) (f b) (f g) := by
  simp only [genericProposal, Proposal.map, preserves.natural, preserves.add, preserves.sub,
    preserves.mul, preserves.div, preserves.neg, preserves.power, preserves.modularPartial]

variable {A R F : Type*} [CommRing A] [CommRing R] [Field F]

noncomputable def fieldArithmetic (coefficients : A →+* F) (p : MvPolynomial (Fin 2) A) : Arithmetic F where
  natural := Nat.cast
  add := (·+·)
  sub := (·-·)
  mul := (·*·)
  div := (·/·)
  neg := Neg.neg
  power := (·^·)
  modularPartial := fun x y dx dy => MvPolynomial.eval₂ coefficients (fun i => if i=0 then x else y)
    ((MvPolynomial.pderiv 0)^[dx] ((MvPolynomial.pderiv 1)^[dy] p))

noncomputable def expressionArithmetic (coefficients : A →+* R) (p : MvPolynomial (Fin 2) A) :
    Arithmetic (Expr R) where
  natural := SEAElkiesRationalKernel59.natural
  add := (·+·)
  sub := (·-·)
  mul := (·*·)
  div := (·/·)
  neg := Neg.neg
  power := SEAEtaRationalPolynomial59.power
  modularPartial := partialAt coefficients p

theorem expression_arithmetic_preserves (coefficients : A →+* R) (f : R →+* F)
    (p : MvPolynomial (Fin 2) A) :
    Preserves (expressionArithmetic coefficients p) (fieldArithmetic (f.comp coefficients) p) (value f) where
  natural := value_natural f
  add := value_add f
  sub := value_sub f
  mul := value_mul f
  div := value_div f
  neg := value_neg f
  power := value_power f
  modularPartial := value_partial_at coefficients f p

/-- Compiling the actual generic eta proposal preserves every native
arithmetic/partial-evaluation step, including the dual eta evaluation.
The rational compiler separately retains its intermediate inverse guards. -/
theorem value_generic_proposal (coefficients : A →+* R) (f : R →+* F)
    (p : MvPolynomial (Fin 2) A) (ell s : ℕ) (a b g : Expr R) :
    (genericProposal (expressionArithmetic coefficients p) ell s a b g).map (value f) =
      genericProposal (fieldArithmetic (f.comp coefficients) p) ell s (value f a) (value f b) (value f g) :=
  generic_proposal_map _ _ _ (expression_arithmetic_preserves coefficients f p) ell s a b g

noncomputable def kernelFromProposal (coefficients : A →+* R) (p : MvPolynomial (Fin 2) A)
    (ell s d degree : ℕ) (a b g : Expr R) : Expr R :=
  let proposed := genericProposal (expressionArithmetic coefficients p) ell s a b g
  kernelCell ell d degree proposed.coordinateSum (curveCell a b d)
    (curveCell proposed.a proposed.b d)

/-- The entire generic eta proposal followed by the actual finite kernel
loop has a polynomial-fraction compilation, coefficient by coefficient. -/
theorem value_kernel_from_proposal (coefficients : A →+* R) (f : R →+* F)
    (p : MvPolynomial (Fin 2) A) (ell s d degree : ℕ) (a b g : Expr R) :
    let proposed := genericProposal (fieldArithmetic (f.comp coefficients) p) ell s
      (value f a) (value f b) (value f g)
    value f (kernelFromProposal coefficients p ell s d degree a b g) =
      SEAElkiesKernelSeriesExtraction.kernelCoefficient
        (SEAElkiesHostTargetCells.hostCurveCoefficient (value f a) (value f b) d)
        (SEAElkiesKernelSeriesExtraction.elkiesLogarithm ell proposed.coordinateSum
          (SEAElkiesHostTargetCells.hostCurveCoefficient (value f a) (value f b) d)
          (SEAElkiesHostTargetCells.hostCurveCoefficient proposed.a proposed.b d)) d degree := by
  dsimp only
  unfold kernelFromProposal
  rw [value_kernel_cell]
  have proposed := value_generic_proposal coefficients f p ell s a b g
  have coordinate := congrArg Proposal.coordinateSum proposed
  have targetA := congrArg Proposal.a proposed
  have targetB := congrArg Proposal.b proposed
  simp only [Proposal.map] at coordinate targetA targetB
  have sourceCells : (fun k => value f (curveCell a b d k)) =
      SEAElkiesHostTargetCells.hostCurveCoefficient (value f a) (value f b) d :=
    funext (value_curve_cell f a b d)
  rw [sourceCells, coordinate]
  have targetCells :
      (fun k => value f (curveCell (genericProposal (expressionArithmetic coefficients p) ell s a b g).a
        (genericProposal (expressionArithmetic coefficients p) ell s a b g).b d k)) =
      SEAElkiesHostTargetCells.hostCurveCoefficient
        (genericProposal (fieldArithmetic (f.comp coefficients) p) ell s (value f a) (value f b) (value f g)).a
        (genericProposal (fieldArithmetic (f.comp coefficients) p) ell s (value f a) (value f b) (value f g)).b d := by
    funext k
    rw [value_curve_cell, targetA, targetB]
  rw [targetCells]

theorem good_kernel_from_proposal (coefficients : A →+* R) (f : R →+* F)
    (p : MvPolynomial (Fin 2) A) (ell s d degree : ℕ) (positive : 0 < d) (a b g : Expr R)
    (aGood : Good f a) (bGood : Good f b)
    (proposalGood :
      let proposed := genericProposal (expressionArithmetic coefficients p) ell s a b g
      Good f proposed.a ∧ Good f proposed.b ∧ Good f proposed.coordinateSum)
    (denominators : ∀ k, 0 < k → k ≤ 2*d+1 → (k : F) ≠ 0) :
    Good f (kernelFromProposal coefficients p ell s d degree a b g) := by
  unfold kernelFromProposal
  apply SEAElkiesRationalGuards59.good_kernel_cell _ _ _ _ _ _ _
    proposalGood.2.2
  · intro k _
    exact SEAElkiesRationalGuards59.good_ode_rows f a b (d-1) (k+1) aGood bGood
      (fun i hi => denominators (2*i+1) (by omega) (by omega))
  · intro k _
    exact SEAElkiesRationalGuards59.good_ode_rows f _ _ (d-1) (k+1) proposalGood.1 proposalGood.2.1
      (fun i hi => denominators (2*i+1) (by omega) (by omega))
  · exact denominators

theorem prime_extension_denominators (p d : ℕ) [Fact (Nat.Prime p)]
    (large : 2*d+1 < p) {K : Type*} [Field K] [Algebra (ZMod p) K] :
    ∀ k, 0 < k → k ≤ 2*d+1 → (k : K) ≠ 0 := by
  intro k positive within zero
  have small := SEAEtaNewton.prime_field_denominators p (2*d+1) large k positive within
  apply small
  apply (algebraMap (ZMod p) K).injective
  simpa only [map_natCast, map_zero] using zero

end Cryptopals.SEAElkiesProposalProgram59
