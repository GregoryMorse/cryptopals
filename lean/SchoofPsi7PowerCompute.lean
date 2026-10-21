import SchoofPsi7PublishedData
import SchoofIntegerCertificate

/-! Source-shaped polynomial quotient multiplication for the published
    seventh-division polynomial. Generated power ladders use this one
    operation, whose meaning at every division-polynomial root is proved
    here independently of the Python certificate producer. -/
namespace Cryptopals.SchoofPsi7PowerCompute

set_option maxRecDepth 8192

abbrev field : ℕ := 233970423115425145524320034830162017933
abbrev inverseLead : ℤ := 200546076956078696163702886997281729657

def initial : List ℤ :=
  Cryptopals.SchoofPsi7PublishedData.coefficients.dropLast

def mulMod (left right : List ℤ) : List ℤ :=
  Cryptopals.SchoofIntegerCertificate.pythonTorsionReduce
    field initial 7 inverseLead
    (Cryptopals.SchoofIntBridge.multiplyIntegerLoops field left right)

noncomputable def denote
    {E : Type*} [Field E] (hom : ZMod field →+* E)
    (x : E) (value : List ℤ) : E :=
  (Cryptopals.SchoofTorsionRing.fromCoefficients
    (Cryptopals.SchoofIntBridge.castCoefficients field value)).eval₂ hom x

theorem inverse_lead_mod_field :
    (7 : ZMod field) * (inverseLead : ZMod field) = 1 := by decide

theorem mulMod_at_root
    {E : Type*} [Field E] (hom : ZMod field →+* E) (x : E)
    (left right : List ℤ)
    (root : (Cryptopals.SchoofTorsionRing.fromCoefficients
      (Cryptopals.SchoofIntBridge.castCoefficients field
        (Cryptopals.SchoofIntBridge.normalizeIntegerCoefficients
          field (initial ++ [7]) inverseLead))).eval₂ hom x = 0) :
    denote hom x (mulMod left right) =
      denote hom x left * denote hom x right := by
  unfold denote mulMod
  rw [Cryptopals.SchoofIntegerCertificate.pythonTorsionReduce_at_root
    field hom initial _ 7 inverseLead x inverse_lead_mod_field root]
  rw [Cryptopals.SchoofIntBridge.multiplyIntegerLoops_correct,
    Polynomial.eval₂_mul]

theorem denote_x
    {E : Type*} [Field E] (hom : ZMod field →+* E) (x : E) :
    denote hom x [0, 1] = x := by
  simp [denote, Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_cons,
    Cryptopals.SchoofTorsionRing.fromCoefficients_empty]

end Cryptopals.SchoofPsi7PowerCompute
