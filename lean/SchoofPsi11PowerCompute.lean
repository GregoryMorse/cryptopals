import SchoofPsi11PublishedData
import SchoofIntegerCertificate

/-! Source-shaped modular polynomial multiplication for the published
    eleventh division polynomial. Generated Frobenius ladders can use this
    reducer; its interpretation at genuine roots follows from the checked
    integer-array reduction theorem. -/
namespace Cryptopals.SchoofPsi11PowerCompute

set_option maxRecDepth 8192

abbrev field : ℕ := 233970423115425145524320034830162017933
abbrev inverseLead : ℤ := 63810115395115948779360009499135095800

def initial : List ℤ :=
  Cryptopals.SchoofPsi11PublishedData.coefficients.dropLast

def mulMod (left right : List ℤ) : List ℤ :=
  Cryptopals.SchoofIntegerCertificate.pythonTorsionReduce
    field initial 11 inverseLead
    (Cryptopals.SchoofIntBridge.multiplyIntegerLoops field left right)

noncomputable def denote
    {E : Type*} [Field E] (hom : ZMod field →+* E)
    (x : E) (value : List ℤ) : E :=
  (Cryptopals.SchoofTorsionRing.fromCoefficients
    (Cryptopals.SchoofIntBridge.castCoefficients field value)).eval₂ hom x

theorem inverse_lead_mod_field :
    (11 : ZMod field) * (inverseLead : ZMod field) = 1 := by decide

theorem mulMod_at_root
    {E : Type*} [Field E] (hom : ZMod field →+* E) (x : E)
    (left right : List ℤ)
    (root : (Cryptopals.SchoofTorsionRing.fromCoefficients
      (Cryptopals.SchoofIntBridge.castCoefficients field
        (Cryptopals.SchoofIntBridge.normalizeIntegerCoefficients
          field (initial ++ [11]) inverseLead))).eval₂ hom x = 0) :
    denote hom x (mulMod left right) =
      denote hom x left * denote hom x right := by
  unfold denote mulMod
  rw [Cryptopals.SchoofIntegerCertificate.pythonTorsionReduce_at_root
    field hom initial _ 11 inverseLead x inverse_lead_mod_field root]
  rw [Cryptopals.SchoofIntBridge.multiplyIntegerLoops_correct,
    Polynomial.eval₂_mul]

theorem denote_x
    {E : Type*} [Field E] (hom : ZMod field →+* E) (x : E) :
    denote hom x [0, 1] = x := by
  simp [denote, Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_cons,
    Cryptopals.SchoofTorsionRing.fromCoefficients_empty]

end Cryptopals.SchoofPsi11PowerCompute
