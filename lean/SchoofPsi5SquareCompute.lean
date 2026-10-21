import SchoofIntegerCertificate
import PrattField

/-! Kernel-checked source-array steps toward the published psi-five
    Frobenius-square certificate. The full exponent remains open. -/
namespace Cryptopals.SchoofPsi5SquareCompute

set_option maxRecDepth 8192
set_option maxHeartbeats 0

abbrev field : Nat := 233970423115425145524320034830162017933
abbrev inverseLead : Int := 140382253869255087314592020898097210760

private instance : Fact (Nat.Prime field) :=
  ⟨by simpa [field] using
    Cryptopals.PrattField.published_field_prime_literal⟩

def initial : List Int :=
  [90033186670036954751298830377,
   233970423110651236017486899728757701973,
   112068689752631556297762310,
   233970423115423624432915291907331914413,
   13014759666539222155795,
   233970423115425145453393985593261037437,
   227093403121869060,
   233970423115425145524319777523470267693,
   233970423115425145524320033881519294828,
   4286143880,
   233970423115425145524320034830156124771,
   0]

private abbrev cubic : List Int := [11279326, -95051, 0, 1]

def mulMod (left right : List Int) : List Int :=
  Cryptopals.SchoofIntegerCertificate.pythonTorsionReduce
    field initial 5 inverseLead
    (Cryptopals.SchoofIntBridge.multiplyIntegerLoops field left right)

noncomputable def denote
    {E : Type*} [Field E] (hom : ZMod field →+* E)
    (x : E) (value : List Int) : E :=
  (Cryptopals.SchoofTorsionRing.fromCoefficients
    (Cryptopals.SchoofIntBridge.castCoefficients field value)).eval₂ hom x

theorem inverse_lead_mod_field :
    (5 : ZMod field) * (inverseLead : ZMod field) = 1 := by decide

theorem mulMod_at_root
    {E : Type*} [Field E] (hom : ZMod field →+* E) (x : E)
    (left right : List Int)
    (root : (Cryptopals.SchoofTorsionRing.fromCoefficients
      (Cryptopals.SchoofIntBridge.castCoefficients field
        (Cryptopals.SchoofIntBridge.normalizeIntegerCoefficients
          field (initial ++ [5]) inverseLead))).eval₂ hom x = 0) :
    (Cryptopals.SchoofTorsionRing.fromCoefficients
      (Cryptopals.SchoofIntBridge.castCoefficients field
        (mulMod left right))).eval₂ hom x =
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field left)).eval₂ hom x *
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field right)).eval₂ hom x := by
  unfold mulMod
  rw [Cryptopals.SchoofIntegerCertificate.pythonTorsionReduce_at_root
    field hom initial _ 5 inverseLead x inverse_lead_mod_field root]
  rw [Cryptopals.SchoofIntBridge.multiplyIntegerLoops_correct,
    Polynomial.eval₂_mul]

theorem denote_mulMod_at_root
    {E : Type*} [Field E] (hom : ZMod field →+* E) (x : E)
    (left right : List Int)
    (root : (Cryptopals.SchoofTorsionRing.fromCoefficients
      (Cryptopals.SchoofIntBridge.castCoefficients field
        (Cryptopals.SchoofIntBridge.normalizeIntegerCoefficients
          field (initial ++ [5]) inverseLead))).eval₂ hom x = 0) :
    denote hom x (mulMod left right) =
      denote hom x left * denote hom x right := by
  exact mulMod_at_root hom x left right root

theorem denote_source_mul
    {E : Type*} [Field E] (hom : ZMod field →+* E) (x : E)
    (left right : List Int) :
    denote hom x (Cryptopals.SchoofIntBridge.multiplyIntegerLoops
      field left right) = denote hom x left * denote hom x right := by
  unfold denote
  rw [Cryptopals.SchoofIntBridge.multiplyIntegerLoops_correct,
    Polynomial.eval₂_mul]

theorem denote_source_add
    {E : Type*} [Field E] (hom : ZMod field →+* E) (x : E)
    (left right : List Int) :
    denote hom x (Cryptopals.SchoofIntBridge.sourceIntegerAdd
      field left right) = denote hom x left + denote hom x right := by
  unfold denote
  rw [Cryptopals.SchoofIntBridge.sourceIntegerAdd_correct,
    Polynomial.eval₂_add]

theorem denote_source_neg
    {E : Type*} [Field E] (hom : ZMod field →+* E) (x : E)
    (value : List Int) :
    denote hom x (Cryptopals.SchoofIntBridge.sourceIntegerNeg
      field value) = -denote hom x value := by
  unfold denote
  rw [Cryptopals.SchoofIntBridge.sourceIntegerNeg_correct,
    Polynomial.eval₂_neg]

theorem denote_x
    {E : Type*} [Field E] (hom : ZMod field →+* E) (x : E) :
    denote hom x [0, 1] = x := by
  simp [denote, Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_cons,
    Cryptopals.SchoofTorsionRing.fromCoefficients_empty]

theorem denote_two
    {E : Type*} [Field E] (hom : ZMod field →+* E) (x : E) :
    denote hom x [2] = 2 := by
  simp [denote, Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_cons,
    Cryptopals.SchoofTorsionRing.fromCoefficients_empty,
    map_ofNat]

theorem source_x_sixteen :
    (Cryptopals.SchoofIntegerCertificate.pythonIntegerPairPower
      field initial 5 inverseLead cubic
      (Cryptopals.SchoofIntegerCertificate.pythonIntegerX
        field initial 5 inverseLead) 16).constant =
    [227837659675687868665745902352085057530,
     109762344902387155969705213755982941821,
     141588716462756833501552309054990898583,
     122165290177673045715999204584626310993,
     205889575313043852546007829303514047702,
     181561073325480183752123086347721966577,
     56152901460740042032905231613437992814,
     159099887718626308978020210442632113381,
     112305803095404269165598370372552543354,
     215252789266191132441091892194300993987,
     157228124333565697795117052199126760476,
     140382253869255087314590051644216348923] := by
  decide +kernel

theorem source_x_sixteen_square :
    (Cryptopals.SchoofIntegerCertificate.pythonIntegerPairMul
      field initial 5 inverseLead cubic
      ⟨[227837659675687868665745902352085057530,
        109762344902387155969705213755982941821,
        141588716462756833501552309054990898583,
        122165290177673045715999204584626310993,
        205889575313043852546007829303514047702,
        181561073325480183752123086347721966577,
        56152901460740042032905231613437992814,
        159099887718626308978020210442632113381,
        112305803095404269165598370372552543354,
        215252789266191132441091892194300993987,
        157228124333565697795117052199126760476,
        140382253869255087314590051644216348923], []⟩
      ⟨[227837659675687868665745902352085057530,
        109762344902387155969705213755982941821,
        141588716462756833501552309054990898583,
        122165290177673045715999204584626310993,
        205889575313043852546007829303514047702,
        181561073325480183752123086347721966577,
        56152901460740042032905231613437992814,
        159099887718626308978020210442632113381,
        112305803095404269165598370372552543354,
        215252789266191132441091892194300993987,
        157228124333565697795117052199126760476,
        140382253869255087314590051644216348923], []⟩).constant =
    [190038688582847433945456377766546416771,
     52466724094853221003452967035167158876,
     201360257808970706565826450167316507598,
     19516847603613066210305457528478307715,
     136013682790508532803460319704298973260,
     208593588005735722962575549688425389247,
     60992330214974996552089981204991743197,
     81005662349044120927467359489215083692,
     54589774212183263029182561385284035708,
     110485631365090586638512623138563961369,
     204046458758966420193030334847600401463,
     32025479327791827392791940280367072731] := by
  decide +kernel

end Cryptopals.SchoofPsi5SquareCompute
