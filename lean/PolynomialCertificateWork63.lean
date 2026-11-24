import GF128HostCertificate63
import PolynomialPostcondition63

set_option autoImplicit false

/-! Finite reconstruction work for an accepted complete factor list.
This bounds the certificate's repeated-product loop, not the entire search. -/
namespace Cryptopals.PolynomialCertificateWork63

private theorem degree_weights_agree (entries : List (List GF128Bit.Word × Nat)) :
    GF128HostCertificate63.degreeWeight entries =
      SquareFreeDegreeBudget63.weight entries := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
      simp [GF128HostCertificate63.degreeWeight,
        SquareFreeDegreeBudget63.weight, ih]

theorem certified_reconstruction_work (value : List GF128Bit.Word)
    (result : PolynomialNormalization63.Result)
    (accepted : PolynomialPostcondition63.certificate value result = true) :
    GF128HostCertificate63.reconstructionMultiplications result.entries ≤
      (GF128WordPolynomial.denote value).natDegree := by
  have sound := PolynomialPostcondition63.certificate_sound value result accepted
  have positiveDegrees : ∀ entry ∈ result.entries, 1 < entry.1.length := by
    intro entry member
    have good := (sound.2.2.1 entry member).1
    rw [SquareFreeDegreeBudget63.entry_length entry good]
    have positiveDegree : 0 < (GF128WordPolynomial.denote entry.1).natDegree :=
      good.2.2.2.1
    omega
  have bounded := GF128HostCertificate63.reconstructionMultiplications_le_degreeWeight
    result.entries positiveDegrees
  rw [degree_weights_agree] at bounded
  exact bounded.trans (le_of_eq sound.2.2.2)

theorem computed_reconstruction_work (value : List GF128Bit.Word)
    (nonempty : GF128WordPolynomial.trimWords value ≠ []) :
    ∃ result : PolynomialNormalization63.Result,
      PolynomialPostcondition63.factor value = some result ∧
      GF128HostCertificate63.reconstructionMultiplications result.entries ≤
        (GF128WordPolynomial.denote value).natDegree := by
  obtain ⟨result, found, accepted, _⟩ :=
    PolynomialPostcondition63.complete_nonzero value nonempty
  exact ⟨result, found, certified_reconstruction_work value result accepted⟩

end Cryptopals.PolynomialCertificateWork63
