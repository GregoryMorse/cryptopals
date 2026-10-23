import SEAElkiesLeafTranscript
import SEAElkiesReachedZeroOperands

set_option autoImplicit false
set_option maxHeartbeats 1200000

/-! A selected y root makes every source point coordinate a constant pair.
This representation invariant is needed to reflect geometric zero to the
literal zero tested by the host; vanishing at a single sign is insufficient
for an arbitrary pair. Kernel Horner values are also quotient-reduced. -/
namespace Cryptopals.SEASignedKernelNormalForm59

open Polynomial SchoofTorsionRing SchoofPairProjective
open SEAElkiesLeafTranscript SEAElkiesIncrementalBaseChange
open SEAElkiesQuotientKernelCheck SEAElkiesReachedZeroOperands

variable {F : Type*} [Field F]

private def Pure (v : Pair F[X]) : Prop := v.timesY = 0
private def PurePoint (v : RawPoint (K := F)) : Prop := Pure v.x ∧ Pure v.y ∧ Pure v.z

private theorem pure_reduce (psi : F[X]) (v : Pair F[X]) (h : Pure v) :
    Pure (reducePair psi v) := by
  change v.timesY = 0 at h
  simp [Pure, reducePair, reduce, h]

private theorem pure_add (u v : Pair F[X]) (hu : Pure u) (hv : Pure v) :
    Pure (add u v) := by
  change u.timesY = 0 at hu
  change v.timesY = 0 at hv
  simp [Pure, add, hu, hv]

private theorem pure_mul (f : F[X]) (u v : Pair F[X]) (hu : Pure u) (hv : Pure v) :
    Pure (mul f u v) := by
  change u.timesY = 0 at hu
  change v.timesY = 0 at hv
  simp [Pure, mul, hu, hv]

private theorem pure_constant (v : F[X]) : Pure (constant v) := rfl

private theorem pure_zero : Pure (zero : Pair F[X]) := rfl
private theorem pure_one : Pure (one : Pair F[X]) := rfl

variable [DecidableEq F]

omit [DecidableEq F] in
private theorem pure_qadd (psi : F[X]) (u v : Pair F[X]) (hu : Pure u) (hv : Pure v) :
    Pure (qadd psi u v) := pure_reduce psi _ (pure_add u v hu hv)

omit [DecidableEq F] in
private theorem pure_qsub (psi : F[X]) (u v : Pair F[X]) (hu : Pure u) (hv : Pure v) :
    Pure (qsub psi u v) := by
  apply pure_qadd psi _ _ hu
  change v.timesY = 0 at hv
  simp [Pure, qneg, neg, hv]

omit [DecidableEq F] in
private theorem pure_qmul (psi f : F[X]) (u v : Pair F[X]) (hu : Pure u) (hv : Pure v) :
    Pure (qmul psi f u v) := pure_reduce psi _ (pure_mul f u v hu hv)

omit [DecidableEq F] in
private theorem pure_qscale (psi f : F[X]) (n : Nat) (v : Pair F[X]) (h : Pure v) :
    Pure (qscale psi f n v) := pure_qmul psi f _ _ (pure_constant _) h

omit [DecidableEq F] in
private theorem pure_infinity : PurePoint (qinfinity (K := F)) :=
  ⟨pure_zero, pure_one, pure_zero⟩

omit [DecidableEq F] in
private theorem pure_double (psi f : F[X]) (a : F) (v : RawPoint (K := F))
    (h : PurePoint v) : PurePoint (qdouble psi f a v) := by
  rcases h with ⟨hx, hy, hz⟩
  have hxx := pure_qmul psi f _ _ hx hx
  have hyy := pure_qmul psi f _ _ hy hy
  have hyyyy := pure_qmul psi f _ _ hyy hyy
  have hs := pure_qscale psi f 4 _ (pure_qmul psi f _ _ hx hyy)
  have hz2 := pure_qmul psi f _ _ hz hz
  have hm := pure_qadd psi _ _ (pure_qscale psi f 3 _ hxx)
    (pure_qmul psi f _ _ (pure_constant (C a)) (pure_qmul psi f _ _ hz2 hz2))
  have hx3 := pure_qsub psi _ _ (pure_qmul psi f _ _ hm hm) (pure_qscale psi f 2 _ hs)
  exact ⟨hx3, pure_qsub psi _ _ (pure_qmul psi f _ _ hm (pure_qsub psi _ _ hs hx3))
    (pure_qscale psi f 8 _ hyyyy), pure_qscale psi f 2 _ (pure_qmul psi f _ _ hy hz)⟩

omit [DecidableEq F] in
private theorem pure_double_host (psi f : F[X]) (a : F) (v : RawPoint (K := F))
    (h : PurePoint v) : PurePoint (qdoubleHost psi f a v) := by
  classical
  unfold qdoubleHost
  split
  · exact pure_infinity
  · exact pure_double psi f a v h

omit [DecidableEq F] in
private theorem pure_cross_x (psi f : F[X]) (u v : RawPoint (K := F))
    (hu : PurePoint u) (hv : PurePoint v) : Pure (qcrossX psi f u v) := by
  rcases hu with ⟨ux, uy, uz⟩
  rcases hv with ⟨vx, vy, vz⟩
  exact pure_qsub psi _ _ (pure_qmul psi f _ _ vx (pure_qmul psi f _ _ uz uz))
    (pure_qmul psi f _ _ ux (pure_qmul psi f _ _ vz vz))

omit [DecidableEq F] in
private theorem pure_cross_y (psi f : F[X]) (u v : RawPoint (K := F))
    (hu : PurePoint u) (hv : PurePoint v) : Pure (qcrossY psi f u v) := by
  rcases hu with ⟨ux, uy, uz⟩
  rcases hv with ⟨vx, vy, vz⟩
  exact pure_qsub psi _ _
    (pure_qmul psi f _ _ vy (pure_qmul psi f _ _ uz (pure_qmul psi f _ _ uz uz)))
    (pure_qmul psi f _ _ uy (pure_qmul psi f _ _ vz (pure_qmul psi f _ _ vz vz)))

omit [DecidableEq F] in
private theorem pure_distinct (psi f : F[X]) (u v : RawPoint (K := F))
    (hu : PurePoint u) (hv : PurePoint v) : PurePoint (qaddDistinct psi f u v) := by
  have hx := pure_cross_x psi f u v hu hv
  have hy := pure_cross_y psi f u v hu hv
  rcases hu with ⟨ux, uy, uz⟩
  rcases hv with ⟨vx, vy, vz⟩
  have hh2 := pure_qmul psi f _ _ hx hx
  have hh3 := pure_qmul psi f _ _ hx hh2
  have hz2 := pure_qmul psi f _ _ vz vz
  have hu1h2 := pure_qmul psi f _ _ (pure_qmul psi f _ _ ux hz2) hh2
  have hx3 := pure_qsub psi _ _ (pure_qsub psi _ _ (pure_qmul psi f _ _ hy hy) hh3)
    (pure_qscale psi f 2 _ hu1h2)
  exact ⟨hx3, pure_qsub psi _ _ (pure_qmul psi f _ _ hy (pure_qsub psi _ _ hu1h2 hx3))
    (pure_qmul psi f _ _ (pure_qmul psi f _ _ uy (pure_qmul psi f _ _ vz hz2)) hh3),
    pure_qmul psi f _ _ (pure_qmul psi f _ _ hx uz) vz⟩

omit [DecidableEq F] in
private theorem pure_add_host (psi f : F[X]) (a : F) (u v : RawPoint (K := F))
    (hu : PurePoint u) (hv : PurePoint v) : PurePoint (qaddHost psi f a u v) := by
  classical
  unfold qaddHost
  split
  · exact hv
  · split
    · exact hu
    · split
      · split
        · exact pure_double_host psi f a u hu
        · exact pure_infinity
      · exact pure_distinct psi f u v hu hv

private theorem pure_increment (psi f : F[X]) (a : F) (base : RawPoint (K := F))
    (h : PurePoint base) (steps : Nat) : PurePoint (qincrement psi f a base steps) := by
  induction steps with
  | zero => exact h
  | succ steps ih => exact pure_add_host psi f a _ base ih h

omit [DecidableEq F] in
private theorem pure_kernel_fold (psi f : F[X]) (x z2 : Pair F[X])
    (hx : Pure x) (hz : Pure z2) (state : Pair F[X] × Pair F[X])
    (h : Pure state.1 ∧ Pure state.2) (lower : List F) :
    Pure (lower.foldl (quotientStep psi f x z2) state).1 ∧
      Pure (lower.foldl (quotientStep psi f x z2) state).2 := by
  induction lower generalizing state with
  | nil => exact h
  | cons coefficient rest ih =>
    apply ih
    dsimp only [quotientStep]
    constructor
    · exact pure_qmul psi f _ _ h.1 hz
    · apply pure_reduce
      exact pure_add _ _ (pure_qmul psi f _ _ h.2 hx)
        (pure_qmul psi f _ _ (pure_constant _) (pure_qmul psi f _ _ h.1 hz))

theorem signed_increment_kernel_constant (psi f : F[X]) (a : F)
    (component : SchoofSplitTermination.RuntimeComponent F) (root : F[X])
    (selected : component.yRoot = some root) (steps : Nat)
    (leading : F) (lower : List F) :
    (quotientKernelAt psi f
      (qincrement psi f a (componentBase component) steps).x
      (qincrement psi f a (componentBase component) steps).z leading lower).2.timesY = 0 := by
  have base : PurePoint (componentBase component) := by
    simp only [componentBase, selected]
    exact ⟨pure_constant _, pure_constant _, pure_one⟩
  have current := pure_increment psi f a _ base steps
  exact (pure_kernel_fold psi f _ _ current.1
    (pure_qmul psi f _ _ current.2.2 current.2.2) _
    ⟨pure_one, pure_constant _⟩ lower).2

omit [DecidableEq F] in
private theorem kernel_fold_reduced (psi f : F[X]) (monic : psi.Monic)
    (x z2 : Pair F[X]) (state : Pair F[X] × Pair F[X])
    (h : ReducedPair psi state.2) (lower : List F) :
    ReducedPair psi (lower.foldl (quotientStep psi f x z2) state).2 := by
  induction lower generalizing state with
  | nil => exact h
  | cons coefficient rest ih =>
    apply ih
    exact reducedPair_reduce psi monic _

omit [DecidableEq F] in
theorem kernel_value_reduced (psi f : F[X]) (monic : psi.Monic)
    (positive : 0 < psi.natDegree) (x z : Pair F[X]) (lower : List F) :
    ReducedPair psi (quotientKernelAt psi f x z 1 lower).2 :=
  kernel_fold_reduced psi f monic x _ _ (reducedPair_one psi monic positive) lower

end Cryptopals.SEASignedKernelNormalForm59
