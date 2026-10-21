import SchoofRootCount
import SchoofOddDegree
import PrattField

/-! The first higher odd Schoof auxiliary prime, five. The classical
    five-division polynomial is made explicit from Mathlib's recurrence
    before certifying any concrete prime-field instance. -/
namespace Cryptopals.SchoofPsi5Initial

open Cryptopals.SchoofTorsionRing Polynomial

theorem classical_psi5_identity
    {K : Type*} [CommRing K] (a b : K) :
    (shortCurve a b).preΨ (5 : ℤ) =
      (shortCurve a b).preΨ₄ * (shortCurve a b).Ψ₂Sq ^ 2 -
        (shortCurve a b).Ψ₃ ^ 3 := by
  simpa using (WeierstrassCurve.preΨ_odd
    (W := shortCurve a b) (m := 2))

/-- Cross-multiplying the classical x-coordinate formulas for doubling
    and tripling produces precisely the five-division polynomial. This
    identity holds over every commutative ring, before dividing by either
    auxiliary polynomial. -/
theorem classical_psi5_double_triple_cross
    {K : Type*} [CommRing K] (a b : K) :
    ((X * (shortCurve a b).Ψ₂Sq - (shortCurve a b).Ψ₃) *
        (shortCurve a b).Ψ₃ ^ 2 -
      (shortCurve a b).Φ (3 : ℤ) *
        (shortCurve a b).Ψ₂Sq) =
      (shortCurve a b).preΨ (5 : ℤ) := by
  rw [WeierstrassCurve.Φ_three, classical_psi5_identity]
  ring

/-- The cubic tangent numerator and the third division polynomial obey
    the exact relation needed to express doubling without expansion. -/
theorem classical_psi3_tangent_relation
    {K : Type*} [CommRing K] (a b : K) :
    (shortCurve a b).Ψ₃ =
      3 * X * (shortCurve a b).Ψ₂Sq -
        (3 * X ^ 2 + C a) ^ 2 := by
  simp [shortCurve, WeierstrassCurve.Ψ₂Sq,
    WeierstrassCurve.Ψ₃, WeierstrassCurve.b₂,
    WeierstrassCurve.b₄, WeierstrassCurve.b₆,
    WeierstrassCurve.b₈]
  simp only [map_ofNat]
  ring_nf

/-- The fourth auxiliary polynomial is fixed by the tangent numerator,
    second denominator, and third division polynomial. -/
theorem classical_psi4_tangent_relation
    {K : Type*} [CommRing K] (a b : K) :
    (shortCurve a b).preΨ₄ =
      2 * (3 * X ^ 2 + C a) * (shortCurve a b).Ψ₃ -
        (shortCurve a b).Ψ₂Sq ^ 2 := by
  simp [shortCurve, WeierstrassCurve.preΨ₄,
    WeierstrassCurve.Ψ₂Sq, WeierstrassCurve.Ψ₃,
    WeierstrassCurve.b₂, WeierstrassCurve.b₄,
    WeierstrassCurve.b₆, WeierstrassCurve.b₈]
  simp only [map_ofNat]
  ring_nf

/-- Away from the doubling and tripling denominators, a five-division
    root is exactly equality of their rational x-coordinate formulas. -/
theorem classical_psi5_root_iff_double_triple_x
    {K : Type*} [Field K] (a b x : K)
    (doubleDenominator :
      ((shortCurve a b).Ψ₂Sq).eval x ≠ 0)
    (tripleDenominator :
      ((shortCurve a b).Ψ₃).eval x ≠ 0) :
    ((shortCurve a b).preΨ (5 : ℤ)).eval x = 0 ↔
      ((X * (shortCurve a b).Ψ₂Sq -
        (shortCurve a b).Ψ₃).eval x) /
          ((shortCurve a b).Ψ₂Sq).eval x =
        ((shortCurve a b).Φ (3 : ℤ)).eval x /
          (((shortCurve a b).Ψ₃).eval x) ^ 2 := by
  rw [div_eq_div_iff doubleDenominator (pow_ne_zero 2 tripleDenominator)]
  have cross := congrArg (fun f : Polynomial K => f.eval x)
    (classical_psi5_double_triple_cross a b)
  simp only [Polynomial.eval_sub, Polynomial.eval_mul,
    Polynomial.eval_pow, Polynomial.eval_X] at cross ⊢
  rw [← cross, sub_eq_zero]

theorem classical_double_triple_denominator_coefficients
    {K : Type*} [CommRing K] (a b : K) :
    (shortCurve a b).Ψ₂Sq * (shortCurve a b).Ψ₃ =
      Cryptopals.SchoofTorsionRing.fromCoefficients
        ([-4 * a ^ 2 * b, -4 * a ^ 3 + 48 * b ^ 2,
          72 * a * b, 20 * a ^ 2, 60 * b, 36 * a,
          0, 12] : List K) := by
  simp only [Cryptopals.SchoofTorsionRing.fromCoefficients_cons,
    Cryptopals.SchoofTorsionRing.fromCoefficients_empty]
  simp [shortCurve, WeierstrassCurve.Ψ₂Sq,
    WeierstrassCurve.Ψ₃, WeierstrassCurve.b₂,
    WeierstrassCurve.b₄, WeierstrassCurve.b₆,
    WeierstrassCurve.b₈]
  simp only [map_ofNat]
  ring_nf

/-- The full short-Weierstrass five-division polynomial, with coefficients
    in low-degree-first order as used by both manual host implementations. -/
theorem classical_psi5_coefficients
    {K : Type*} [CommRing K] (a b : K) :
    (shortCurve a b).preΨ (5 : ℤ) =
      Cryptopals.SchoofTorsionRing.fromCoefficients
        ([a ^ 6 - 32 * a ^ 3 * b ^ 2 - 256 * b ^ 4,
          -100 * a ^ 4 * b - 640 * a * b ^ 3,
          -50 * a ^ 5 - 240 * a ^ 2 * b ^ 2,
          -80 * a ^ 3 * b - 1600 * b ^ 3,
          -125 * a ^ 4 - 1920 * a * b ^ 2,
          -696 * a ^ 2 * b,
          -300 * a ^ 3 - 240 * b ^ 2,
          240 * a * b,
          -105 * a ^ 2,
          380 * b,
          62 * a,
          0,
          5] : List K) := by
  rw [classical_psi5_identity]
  simp only [Cryptopals.SchoofTorsionRing.fromCoefficients_cons,
    Cryptopals.SchoofTorsionRing.fromCoefficients_empty]
  simp [shortCurve, WeierstrassCurve.preΨ₄,
    WeierstrassCurve.Ψ₂Sq, WeierstrassCurve.Ψ₃,
    WeierstrassCurve.b₂, WeierstrassCurve.b₄,
    WeierstrassCurve.b₆, WeierstrassCurve.b₈]
  simp only [map_ofNat]
  ring_nf

private abbrev publishedField : ℕ :=
  233970423115425145524320034830162017933

private instance : Fact (Nat.Prime publishedField) :=
  ⟨by simpa [publishedField] using
    Cryptopals.PrattField.published_field_prime_literal⟩

private def publishedCoefficients : List ℤ :=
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
       0, 5]

private noncomputable def publishedPsi5 : Polynomial (ZMod publishedField) :=
  Cryptopals.SchoofTorsionRing.fromCoefficients
    (Cryptopals.SchoofIntBridge.castCoefficients
      publishedField publishedCoefficients)

theorem published_psi5_represents_classical :
    publishedPsi5 =
      (shortCurve (-95051 : ZMod publishedField)
        (11279326 : ZMod publishedField)).preΨ (5 : ℤ) := by
  rw [classical_psi5_coefficients]
  unfold publishedPsi5 publishedCoefficients
  congr 1

private def publishedDoubleTripleDenominatorCoefficients : List ℤ :=
  [233970423115425145523912413857536150229,
   9541739626355852,
   233970423115425145524319957638154492861,
   180693852020,
   676759560,
   233970423115425145524320034830158596097,
   0, 12]

private noncomputable def publishedDoubleTripleDenominator :
    Polynomial (ZMod publishedField) :=
  Cryptopals.SchoofTorsionRing.fromCoefficients
    (Cryptopals.SchoofIntBridge.castCoefficients
      publishedField publishedDoubleTripleDenominatorCoefficients)

theorem published_double_triple_denominator_represents_classical :
    publishedDoubleTripleDenominator =
      (shortCurve (-95051 : ZMod publishedField)
        (11279326 : ZMod publishedField)).Ψ₂Sq *
      (shortCurve (-95051 : ZMod publishedField)
        (11279326 : ZMod publishedField)).Ψ₃ := by
  rw [classical_double_triple_denominator_coefficients]
  unfold publishedDoubleTripleDenominator
    publishedDoubleTripleDenominatorCoefficients
  congr 1

private def denominatorBezoutLeft : List ℤ :=
  [195228919722239152506424286955310813746,
   93923348037641286661035308046173085430,
   95514473833710362278695076746734994319,
   199601926492936159347352621073852198106,
   226448482714394218855256622031773769418,
   125185084273919946276729352158569739553,
   40779790658099433397977521481099618191]

private def denominatorBezoutRight : List ℤ :=
  [54827227160158508622557301806257413608,
   28851114464402074283872564072379780575,
   228704175909372204550505010907050000926,
   157946064570356739561739083610411241356,
   11053912285330439132331158130582001833,
   204851590467214048194267722676980935165,
   194416608716359228814607043081400628477,
   16079087659004315424495171745517692776,
   226711611111002380943444958281770222740,
   107478547919596474368964089690802462179,
   45327224517293833019829451113163449325,
   119491167376456570973362719700469669548]

theorem published_psi5_denominators_bezout_source :
    Cryptopals.SchoofIntBridge.sourceIntegerAdd publishedField
      (Cryptopals.SchoofIntBridge.multiplyIntegerLoops publishedField
        denominatorBezoutLeft publishedCoefficients)
      (Cryptopals.SchoofIntBridge.multiplyIntegerLoops publishedField
        denominatorBezoutRight
        publishedDoubleTripleDenominatorCoefficients) = [1] := by
  set_option maxRecDepth 8192 in
  decide

theorem published_psi5_denominators_coprime :
    IsCoprime publishedPsi5 publishedDoubleTripleDenominator := by
  let leftPoly : Polynomial (ZMod publishedField) :=
    Cryptopals.SchoofTorsionRing.fromCoefficients
      (Cryptopals.SchoofIntBridge.castCoefficients
        publishedField denominatorBezoutLeft)
  let rightPoly : Polynomial (ZMod publishedField) :=
    Cryptopals.SchoofTorsionRing.fromCoefficients
      (Cryptopals.SchoofIntBridge.castCoefficients
        publishedField denominatorBezoutRight)
  have mapped := congrArg
    (fun values : List ℤ =>
      Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients
          publishedField values))
    published_psi5_denominators_bezout_source
  rw [Cryptopals.SchoofIntBridge.sourceIntegerAdd_correct,
    Cryptopals.SchoofIntBridge.multiplyIntegerLoops_correct,
    Cryptopals.SchoofIntBridge.multiplyIntegerLoops_correct]
    at mapped
  have oneList : Cryptopals.SchoofTorsionRing.fromCoefficients
      (Cryptopals.SchoofIntBridge.castCoefficients
        publishedField [1]) = 1 := by
    simp [Cryptopals.SchoofIntBridge.castCoefficients,
      Cryptopals.SchoofTorsionRing.fromCoefficients_cons,
      Cryptopals.SchoofTorsionRing.fromCoefficients_empty]
  rw [oneList] at mapped
  exact ⟨leftPoly, rightPoly, mapped⟩

/-- The actual published five-division roots avoid both exceptional
    denominators, even after passage to any extension field. -/
theorem published_psi5_root_denominators_nonzero
    {K : Type*} [Field K]
    [Algebra (ZMod publishedField) K]
    (x : K)
    (root : ((((shortCurve (-95051 : ZMod publishedField)
      (11279326 : ZMod publishedField)).preΨ (5 : ℤ)).map
        (algebraMap (ZMod publishedField) K)).eval x = 0)) :
    ((((shortCurve (-95051 : ZMod publishedField)
      (11279326 : ZMod publishedField)).Ψ₂Sq).map
        (algebraMap (ZMod publishedField) K)).eval x ≠ 0) ∧
    ((((shortCurve (-95051 : ZMod publishedField)
      (11279326 : ZMod publishedField)).Ψ₃).map
        (algebraMap (ZMod publishedField) K)).eval x ≠ 0) := by
  let hom := algebraMap (ZMod publishedField) K
  have coprime : IsCoprime
      (((shortCurve (-95051 : ZMod publishedField)
        (11279326 : ZMod publishedField)).preΨ (5 : ℤ)).map hom)
      ((((shortCurve (-95051 : ZMod publishedField)
        (11279326 : ZMod publishedField)).Ψ₂Sq *
          (shortCurve (-95051 : ZMod publishedField)
            (11279326 : ZMod publishedField)).Ψ₃)).map hom) := by
    rw [← published_psi5_represents_classical,
      ← published_double_triple_denominator_represents_classical]
    exact published_psi5_denominators_coprime.map
      (Polynomial.mapRingHom hom)
  have atRoot := coprime.map (Polynomial.evalRingHom x)
  have denominator :
      ((((shortCurve (-95051 : ZMod publishedField)
        (11279326 : ZMod publishedField)).Ψ₂Sq *
          (shortCurve (-95051 : ZMod publishedField)
            (11279326 : ZMod publishedField)).Ψ₃)).map hom).eval x ≠ 0 :=
    (atRoot.ne_zero_or_ne_zero).resolve_left (by
      simpa [hom] using root)
  simp only [Polynomial.map_mul, Polynomial.eval_mul] at denominator
  exact mul_ne_zero_iff.mp denominator

private def bezoutLeft : List ℤ :=
  [145954449337503204941743537372948875542,
   139576503024363128796707306639718863797,
   165936790178378126903205906551054646519,
   27708523313035969315595668174400470410,
   12091172907018981169354325537943236218,
   205953244656141843022810669289616299606,
   207789273347538215481437106455791813598,
   2245273971945585313307667671628457581,
   211586098879276491796979433527437291359,
   199566211474926669511472381557513970889,
   231941453471918029114101616744368850352]

private def bezoutRight : List ℤ :=
  [139490141488987596381221843289886394125,
   16809594123258912678116446842234123761,
   184042519616611134008023951055527963171,
   116146116712308189472478198129099139479,
   193223022730813853058843311293755388663,
   134902454905603298962069472403766511363,
   19422263417751903504097541871605753227,
   97036251114952707798074313819715351332,
   41385581489790443692679636586425036954,
   20745397337635257157799210376531441117,
   158847299713658303350617327659495349209,
   136651827620956927923371555158077274426]

theorem published_psi5_bezout_source :
    Cryptopals.SchoofIntBridge.sourceIntegerAdd publishedField
      (Cryptopals.SchoofIntBridge.multiplyIntegerLoops publishedField
        bezoutLeft publishedCoefficients)
      (Cryptopals.SchoofIntBridge.multiplyIntegerLoops publishedField
        bezoutRight
        (Cryptopals.SchoofIntegerCertificate.integerDerivative
          publishedField publishedCoefficients)) = [1] := by
  set_option maxRecDepth 8192 in
  decide

/-- An explicit source-array Bézout identity, checked by Lean's kernel,
    certifies that the published curve's classical five-division
    polynomial is squarefree. No general separability premise is used. -/
theorem published_psi5_squarefree : Squarefree
    ((shortCurve (-95051 : ZMod publishedField)
      (11279326 : ZMod publishedField)).preΨ (5 : ℤ)) := by
  let leftPoly : Polynomial (ZMod publishedField) :=
    Cryptopals.SchoofTorsionRing.fromCoefficients
      (Cryptopals.SchoofIntBridge.castCoefficients
        publishedField bezoutLeft)
  let rightPoly : Polynomial (ZMod publishedField) :=
    Cryptopals.SchoofTorsionRing.fromCoefficients
      (Cryptopals.SchoofIntBridge.castCoefficients
        publishedField bezoutRight)
  have mapped := congrArg
    (fun values : List ℤ =>
      Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients
          publishedField values))
    published_psi5_bezout_source
  rw [Cryptopals.SchoofIntBridge.sourceIntegerAdd_correct,
    Cryptopals.SchoofIntBridge.multiplyIntegerLoops_correct,
    Cryptopals.SchoofIntBridge.multiplyIntegerLoops_correct,
    Cryptopals.SchoofIntegerCertificate.integerDerivative_correct]
    at mapped
  have oneList : Cryptopals.SchoofTorsionRing.fromCoefficients
      (Cryptopals.SchoofIntBridge.castCoefficients
        publishedField [1]) = 1 := by
    simp [Cryptopals.SchoofIntBridge.castCoefficients,
      Cryptopals.SchoofTorsionRing.fromCoefficients_cons,
      Cryptopals.SchoofTorsionRing.fromCoefficients_empty]
  rw [oneList] at mapped
  have bezout : leftPoly * publishedPsi5 +
      rightPoly * publishedPsi5.derivative = 1 := by
    exact mapped
  have coprime : IsCoprime publishedPsi5 publishedPsi5.derivative :=
    ⟨leftPoly, rightPoly, bezout⟩
  have separable : publishedPsi5.Separable :=
    (Polynomial.separable_def publishedPsi5).mpr coprime
  rw [← published_psi5_represents_classical]
  exact PerfectField.separable_iff_squarefree.mp separable

/-- The published curve has all twelve distinct geometric x-coordinates
    of five-torsion. The Bézout certificate above supplies separability. -/
theorem published_psi5_rootSet_card_twelve
    {K : Type*} [Field K] [IsAlgClosed K]
    [Algebra (ZMod publishedField) K] :
    Fintype.card
      (((shortCurve (-95051 : ZMod publishedField)
        (11279326 : ZMod publishedField)).preΨ (5 : ℤ)).rootSet K) =
      12 := by
  let psi := (shortCurve (-95051 : ZMod publishedField)
    (11279326 : ZMod publishedField)).preΨ (5 : ℤ)
  have separable : psi.Separable :=
    PerfectField.separable_iff_squarefree.mpr published_psi5_squarefree
  have degree : psi.natDegree = 12 := by
    simpa [psi] using
      SchoofOddDegree.odd_classical_degree publishedField
        (-95051) 11279326 5 (by decide) (by decide)
  exact (Polynomial.card_rootSet_eq_natDegree separable
    (IsAlgClosed.splits (psi.map (algebraMap (ZMod publishedField) K)))).trans degree


end Cryptopals.SchoofPsi5Initial
