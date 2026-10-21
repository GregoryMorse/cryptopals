import SchoofPairProjective

set_option autoImplicit false

/-! Quotient-reduced arguments actually sent to the host's `same_point`
zero tests. The x/y cross differences are reduced by their constructors;
the two infinity coordinates require a point-trajectory invariant. -/
namespace Cryptopals.SEAElkiesReachedZeroOperands

open Polynomial SchoofTorsionRing SchoofPairProjective

def ReducedPair {F : Type*} [Field F]
    (psi : F[X]) (value : Pair F[X]) : Prop :=
  reducePair psi value = value

theorem reducedPair_reduce {F : Type*} [Field F]
    (psi : F[X]) (monic : psi.Monic) (value : Pair F[X]) :
    ReducedPair psi (reducePair psi value) := by
  apply Pair.ext
  · exact (Polynomial.modByMonic_eq_self_iff monic).2
      (Polynomial.degree_modByMonic_lt value.constant monic)
  · exact (Polynomial.modByMonic_eq_self_iff monic).2
      (Polynomial.degree_modByMonic_lt value.timesY monic)

theorem reducedPair_qadd {F : Type*} [Field F] [DecidableEq F]
    (psi : F[X]) (monic : psi.Monic) (left right : Pair F[X]) :
    ReducedPair psi (qadd psi left right) := by
  exact reducedPair_reduce psi monic _

theorem reducedPair_qmul {F : Type*} [Field F] [DecidableEq F]
    (psi f : F[X]) (monic : psi.Monic) (left right : Pair F[X]) :
    ReducedPair psi (qmul psi f left right) := by
  exact reducedPair_reduce psi monic _

theorem reducedPair_qsub {F : Type*} [Field F] [DecidableEq F]
    (psi : F[X]) (monic : psi.Monic) (left right : Pair F[X]) :
    ReducedPair psi (qsub psi left right) := by
  exact reducedPair_qadd psi monic _ _

theorem reducedPair_qsameCrossX {F : Type*} [Field F] [DecidableEq F]
    (psi f : F[X]) (monic : psi.Monic)
    (left right : RawPoint (K := F)) :
    ReducedPair psi (qsameCrossX psi f left right) := by
  exact reducedPair_qsub psi monic _ _

theorem reducedPair_qsameCrossY {F : Type*} [Field F] [DecidableEq F]
    (psi f : F[X]) (monic : psi.Monic)
    (left right : RawPoint (K := F)) :
    ReducedPair psi (qsameCrossY psi f left right) := by
  exact reducedPair_qsub psi monic _ _

theorem reducedPair_zero {F : Type*} [Field F]
    (psi : F[X]) : ReducedPair psi SchoofTorsionRing.zero := by
  simp [ReducedPair, reducePair, reduce, SchoofTorsionRing.zero]

theorem reducedPair_one {F : Type*} [Field F]
    (psi : F[X]) (monic : psi.Monic)
    (positive : 0 < psi.natDegree) :
    ReducedPair psi SchoofTorsionRing.one := by
  have degree : (1 : F[X]).degree < psi.degree := by
    rw [Polynomial.degree_eq_natDegree monic.ne_zero]
    simpa using positive
  apply Pair.ext
  · exact (Polynomial.modByMonic_eq_self_iff monic).2 degree
  · simp [reducePair, reduce, SchoofTorsionRing.one]

theorem reducedPair_ySymbol {F : Type*} [Field F]
    (psi : F[X]) (monic : psi.Monic)
    (positive : 0 < psi.natDegree) :
    ReducedPair psi SchoofTorsionRing.ySymbol := by
  have degree : (1 : F[X]).degree < psi.degree := by
    rw [Polynomial.degree_eq_natDegree monic.ne_zero]
    simpa using positive
  apply Pair.ext
  · simp [reducePair, reduce, SchoofTorsionRing.ySymbol]
  · exact (Polynomial.modByMonic_eq_self_iff monic).2 degree

def ReducedZ {F : Type*} [Field F]
    (psi : F[X]) (point : RawPoint (K := F)) : Prop :=
  ReducedPair psi point.z

def ReducedY {F : Type*} [Field F]
    (psi : F[X]) (point : RawPoint (K := F)) : Prop :=
  ReducedPair psi point.y

theorem reducedZ_qinfinity {F : Type*} [Field F] [DecidableEq F]
    (psi : F[X]) : ReducedZ psi (qinfinity (K := F)) := by
  exact reducedPair_zero psi

theorem reducedY_qinfinity {F : Type*} [Field F] [DecidableEq F]
    (psi : F[X]) (monic : psi.Monic)
    (positive : 0 < psi.natDegree) :
    ReducedY psi (qinfinity (K := F)) := by
  exact reducedPair_one psi monic positive

theorem reducedZ_qdouble {F : Type*} [Field F] [DecidableEq F]
    (psi f : F[X]) (monic : psi.Monic) (a : F)
    (point : RawPoint (K := F)) :
    ReducedZ psi (qdouble psi f a point) := by
  exact reducedPair_qmul psi f monic _ _

theorem reducedY_qdouble {F : Type*} [Field F] [DecidableEq F]
    (psi f : F[X]) (monic : psi.Monic) (a : F)
    (point : RawPoint (K := F)) :
    ReducedY psi (qdouble psi f a point) := by
  exact reducedPair_qsub psi monic _ _

theorem reducedZ_qdoubleHost {F : Type*} [Field F] [DecidableEq F]
    (psi f : F[X]) (monic : psi.Monic) (a : F)
    (point : RawPoint (K := F)) :
    ReducedZ psi (qdoubleHost psi f a point) := by
  classical
  by_cases exceptional : point.z = SchoofTorsionRing.zero ∨
      point.y = SchoofTorsionRing.zero
  · simpa [qdoubleHost, exceptional] using
      reducedZ_qinfinity (F := F) psi
  · simpa [qdoubleHost, exceptional] using
      reducedZ_qdouble psi f monic a point

theorem reducedY_qdoubleHost {F : Type*} [Field F] [DecidableEq F]
    (psi f : F[X]) (monic : psi.Monic)
    (positive : 0 < psi.natDegree) (a : F)
    (point : RawPoint (K := F)) :
    ReducedY psi (qdoubleHost psi f a point) := by
  classical
  by_cases exceptional : point.z = SchoofTorsionRing.zero ∨
      point.y = SchoofTorsionRing.zero
  · simpa [qdoubleHost, exceptional] using
      reducedY_qinfinity (F := F) psi monic positive
  · simpa [qdoubleHost, exceptional] using
      reducedY_qdouble psi f monic a point

theorem reducedZ_qaddDistinct {F : Type*} [Field F] [DecidableEq F]
    (psi f : F[X]) (monic : psi.Monic)
    (left right : RawPoint (K := F)) :
    ReducedZ psi (qaddDistinct psi f left right) := by
  exact reducedPair_qmul psi f monic _ _

theorem reducedY_qaddDistinct {F : Type*} [Field F] [DecidableEq F]
    (psi f : F[X]) (monic : psi.Monic)
    (left right : RawPoint (K := F)) :
    ReducedY psi (qaddDistinct psi f left right) := by
  exact reducedPair_qsub psi monic _ _

theorem reducedZ_qaddHost {F : Type*} [Field F] [DecidableEq F]
    (psi f : F[X]) (monic : psi.Monic) (a : F)
    (left right : RawPoint (K := F))
    (leftReduced : ReducedZ psi left)
    (rightReduced : ReducedZ psi right) :
    ReducedZ psi (qaddHost psi f a left right) := by
  classical
  by_cases leftZero : left.z = SchoofTorsionRing.zero
  · simpa [qaddHost, leftZero] using rightReduced
  · by_cases rightZero : right.z = SchoofTorsionRing.zero
    · simpa [qaddHost, leftZero, rightZero] using leftReduced
    · by_cases sameX : qcrossX psi f left right =
        SchoofTorsionRing.zero
      · by_cases sameY : qcrossY psi f left right =
          SchoofTorsionRing.zero
        · simpa [qaddHost, leftZero, rightZero, sameX, sameY] using
            reducedZ_qdoubleHost psi f monic a left
        · simpa [qaddHost, leftZero, rightZero, sameX, sameY] using
            reducedZ_qinfinity (F := F) psi
      · simpa [qaddHost, leftZero, rightZero, sameX] using
          reducedZ_qaddDistinct psi f monic left right

theorem reducedY_qaddHost {F : Type*} [Field F] [DecidableEq F]
    (psi f : F[X]) (monic : psi.Monic)
    (positive : 0 < psi.natDegree) (a : F)
    (left right : RawPoint (K := F))
    (leftReduced : ReducedY psi left)
    (rightReduced : ReducedY psi right) :
    ReducedY psi (qaddHost psi f a left right) := by
  classical
  by_cases leftZero : left.z = SchoofTorsionRing.zero
  · simpa [qaddHost, leftZero] using rightReduced
  · by_cases rightZero : right.z = SchoofTorsionRing.zero
    · simpa [qaddHost, leftZero, rightZero] using leftReduced
    · by_cases sameX : qcrossX psi f left right =
        SchoofTorsionRing.zero
      · by_cases sameY : qcrossY psi f left right =
          SchoofTorsionRing.zero
        · simpa [qaddHost, leftZero, rightZero, sameX, sameY] using
            reducedY_qdoubleHost psi f monic positive a left
        · simpa [qaddHost, leftZero, rightZero, sameX, sameY] using
            reducedY_qinfinity (F := F) psi monic positive
      · simpa [qaddHost, leftZero, rightZero, sameX] using
          reducedY_qaddDistinct psi f monic left right

end Cryptopals.SEAElkiesReachedZeroOperands
