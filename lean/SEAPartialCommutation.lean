import SEAElkiesPartialSemantics

set_option autoImplicit false
set_option Elab.async false

/-! Source sparse partials and compiled rational partials visit the two
derivative orders in opposite order. Formal polynomial partials commute
over every commutative ring, including the whole fiber quotient. -/
namespace Cryptopals.SEAPartialCommutation

open MvPolynomial

theorem pderiv_commute {R I : Type*} [CommRing R] (i j : I) :
    Function.Commute (pderiv (R:=R) i) (pderiv j) := by
  classical
  intro polynomial
  induction polynomial using MvPolynomial.induction_on' with
  | add left right hl hr => simp only [map_add,hl,hr]
  | monomial exponent coefficient =>
      by_cases same : i=j
      · subst j; rfl
      · simp only [pderiv_monomial]
        have powers : (exponent-Finsupp.single j 1)-Finsupp.single i 1=
            (exponent-Finsupp.single i 1)-Finsupp.single j 1 := by
          apply Finsupp.ext
          intro k
          change (exponent k-(Finsupp.single j 1) k)-(Finsupp.single i 1) k=
            (exponent k-(Finsupp.single i 1) k)-(Finsupp.single j 1) k
          omega
        have leftEntry : ((exponent-Finsupp.single j 1 : I→₀Nat) i : Nat)=exponent i := by
          simp [Finsupp.tsub_apply,same]
        have rightEntry : ((exponent-Finsupp.single i 1 : I→₀Nat) j : Nat)=exponent j := by
          simp [Finsupp.tsub_apply,Ne.symm same]
        rw [powers,leftEntry,rightEntry]
        congr 1
        ring

theorem mixed_agreement {R : Type*} [CommRing R] (dx dy : Nat) (polynomial : MvPolynomial (Fin 2) R) :
    SEAElkiesPartialSemantics.mixed dx dy polynomial=
      (pderiv 0)^[dx] ((pderiv 1)^[dy] polynomial) := by
  exact (pderiv_commute (R:=R) (1 : Fin 2) 0).iterate_iterate dy dx polynomial

theorem iterated_map {R S I : Type*} [CommRing R] [CommRing S] (hom : R→+*S)
    (polynomial : MvPolynomial I R) (index : I) (count : Nat) :
    (pderiv index)^[count] (MvPolynomial.map hom polynomial)=
      MvPolynomial.map hom ((pderiv index)^[count] polynomial) := by
  induction count with
  | zero => rfl
  | succ count ih => rw [Function.iterate_succ_apply',Function.iterate_succ_apply',ih,pderiv_map]

end Cryptopals.SEAPartialCommutation
