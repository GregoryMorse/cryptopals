import SchoofPsi7XStage0
import SchoofPsi7XStage1
import SchoofPsi7XStage2
import SchoofPsi7XStage3
import SchoofPsi7XStage4
import SchoofPsi7XStage5
import SchoofPsi7XStage6
import SchoofPsi7XStage7
import SchoofPsi7XStage8
import SchoofPsi7XStage9
import SchoofPsi7XStage10
import SchoofPsi7XStage11
import SchoofPsi7XStage12
import SchoofPsi7XStage13
import SchoofPsi7XStage14
import SchoofPsi7XStage15
import SchoofPsi7XStage16
import SchoofPsi7XStage17
import SchoofPsi7XStage18
import SchoofPsi7XStage19
import SchoofPsi7XStage20
import SchoofPsi7XStage21
import SchoofPsi7XStage22
import SchoofPsi7YRatioStage0
import SchoofPsi7YRatioStage1
import SchoofPsi7YRatioStage2
import SchoofPsi7YRatioStage3
import SchoofPsi7YRatioStage4
import SchoofPsi7YRatioStage5
import SchoofPsi7YRatioStage6
import SchoofPsi7YRatioStage7
import SchoofPsi7YRatioStage8
import SchoofPsi7YRatioStage9
import SchoofPsi7YRatioStage10
import SchoofPsi7YRatioStage11
import SchoofPsi7YRatioStage12
import SchoofPsi7YRatioStage13
import SchoofPsi7YRatioStage14
import SchoofPsi7YRatioStage15
import SchoofPsi7YRatioStage16
import SchoofPsi7YRatioStage17
import SchoofPsi7YRatioStage18
import SchoofPsi7YRatioStage19
import SchoofPsi7YRatioStage20
import SchoofPsi7YRatioStage21
import SchoofPsi7XSquareStage0
import SchoofPsi7XSquareStage1
import SchoofPsi7XSquareStage2
import SchoofPsi7XSquareStage3
import SchoofPsi7XSquareStage4
import SchoofPsi7XSquareStage5
import SchoofPsi7XSquareStage6
import SchoofPsi7XSquareStage7
import SchoofPsi7XSquareStage8
import SchoofPsi7XSquareStage9
import SchoofPsi7XSquareStage10
import SchoofPsi7XSquareStage11
import SchoofPsi7XSquareStage12
import SchoofPsi7XSquareStage13
import SchoofPsi7XSquareStage14
import SchoofPsi7XSquareStage15
import SchoofPsi7XSquareStage16
import SchoofPsi7XSquareStage17
import SchoofPsi7XSquareStage18
import SchoofPsi7XSquareStage19
import SchoofPsi7XSquareStage20
import SchoofPsi7XSquareStage21
import SchoofPsi7XSquareStage22
import SchoofPsi7YConjugateStage0
import SchoofPsi7YConjugateStage1
import SchoofPsi7YConjugateStage2
import SchoofPsi7YConjugateStage3
import SchoofPsi7YConjugateStage4
import SchoofPsi7YConjugateStage5
import SchoofPsi7YConjugateStage6
import SchoofPsi7YConjugateStage7
import SchoofPsi7YConjugateStage8
import SchoofPsi7YConjugateStage9
import SchoofPsi7YConjugateStage10
import SchoofPsi7YConjugateStage11
import SchoofPsi7YConjugateStage12
import SchoofPsi7YConjugateStage13
import SchoofPsi7YConjugateStage14
import SchoofPsi7YConjugateStage15
import SchoofPsi7YConjugateStage16
import SchoofPsi7YConjugateStage17
import SchoofPsi7YConjugateStage18
import SchoofPsi7YConjugateStage19
import SchoofPsi7YConjugateStage20
import SchoofPsi7YConjugateStage21
import SchoofPsi7YConjugateStage22

/-! Complete binary powers from individually kernel-checked products. -/
namespace Cryptopals.SchoofPsi7PowerStages

theorem x_ladder
    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)
    (mulMeaning : ∀ left right,
      denote (Cryptopals.SchoofPsi7PowerCompute.mulMod left right) =
        denote left * denote right)
    (baseMeaning : denote [0, 1] = base) :
    denote Cryptopals.SchoofPsi7XStage22.value2 =
      base ^ 233970423115425145524320034830162017933 := by
  have h0 : denote Cryptopals.SchoofPsi7XStage0.value0 = base ^ 1 := by
    simpa only [Cryptopals.SchoofPsi7XStage0.value0, pow_one] using baseMeaning
  have h1 : denote Cryptopals.SchoofPsi7XStage1.value0 = base ^ 88 := by
    rw [Cryptopals.SchoofPsi7XStage1.boundary]
    exact Cryptopals.SchoofPsi7XStage0.ladder denote base mulMeaning baseMeaning h0
  have h2 : denote Cryptopals.SchoofPsi7XStage2.value0 = base ^ 11265 := by
    rw [Cryptopals.SchoofPsi7XStage2.boundary]
    exact Cryptopals.SchoofPsi7XStage1.ladder denote base mulMeaning baseMeaning h1
  have h3 : denote Cryptopals.SchoofPsi7XStage3.value0 = base ^ 720977 := by
    rw [Cryptopals.SchoofPsi7XStage3.boundary]
    exact Cryptopals.SchoofPsi7XStage2.ladder denote base mulMeaning baseMeaning h2
  have h4 : denote Cryptopals.SchoofPsi7XStage4.value0 = base ^ 92285058 := by
    rw [Cryptopals.SchoofPsi7XStage4.boundary]
    exact Cryptopals.SchoofPsi7XStage3.ladder denote base mulMeaning baseMeaning h3
  have h5 : denote Cryptopals.SchoofPsi7XStage5.value0 = base ^ 1476560958 := by
    rw [Cryptopals.SchoofPsi7XStage5.boundary]
    exact Cryptopals.SchoofPsi7XStage4.ladder denote base mulMeaning baseMeaning h4
  have h6 : denote Cryptopals.SchoofPsi7XStage6.value0 = base ^ 94499901324 := by
    rw [Cryptopals.SchoofPsi7XStage6.boundary]
    exact Cryptopals.SchoofPsi7XStage5.ladder denote base mulMeaning baseMeaning h5
  have h7 : denote Cryptopals.SchoofPsi7XStage7.value0 = base ^ 6047993684746 := by
    rw [Cryptopals.SchoofPsi7XStage7.boundary]
    exact Cryptopals.SchoofPsi7XStage6.ladder denote base mulMeaning baseMeaning h6
  have h8 : denote Cryptopals.SchoofPsi7XStage8.value0 = base ^ 387071595823816 := by
    rw [Cryptopals.SchoofPsi7XStage8.boundary]
    exact Cryptopals.SchoofPsi7XStage7.ladder denote base mulMeaning baseMeaning h7
  have h9 : denote Cryptopals.SchoofPsi7XStage9.value0 = base ^ 12386291066362140 := by
    rw [Cryptopals.SchoofPsi7XStage9.boundary]
    exact Cryptopals.SchoofPsi7XStage8.ladder denote base mulMeaning baseMeaning h8
  have h10 : denote Cryptopals.SchoofPsi7XStage10.value0 = base ^ 3170890512988707840 := by
    rw [Cryptopals.SchoofPsi7XStage10.boundary]
    exact Cryptopals.SchoofPsi7XStage9.ladder denote base mulMeaning baseMeaning h9
  have h11 : denote Cryptopals.SchoofPsi7XStage11.value0 = base ^ 101468496415638650932 := by
    rw [Cryptopals.SchoofPsi7XStage11.boundary]
    exact Cryptopals.SchoofPsi7XStage10.ladder denote base mulMeaning baseMeaning h10
  have h12 : denote Cryptopals.SchoofPsi7XStage12.value0 = base ^ 12987967541201747319297 := by
    rw [Cryptopals.SchoofPsi7XStage12.boundary]
    exact Cryptopals.SchoofPsi7XStage11.ladder denote base mulMeaning baseMeaning h11
  have h13 : denote Cryptopals.SchoofPsi7XStage13.value0 = base ^ 831229922636911828435018 := by
    rw [Cryptopals.SchoofPsi7XStage13.boundary]
    exact Cryptopals.SchoofPsi7XStage12.ladder denote base mulMeaning baseMeaning h12
  have h14 : denote Cryptopals.SchoofPsi7XStage14.value0 = base ^ 53198715048762357019841155 := by
    rw [Cryptopals.SchoofPsi7XStage14.boundary]
    exact Cryptopals.SchoofPsi7XStage13.ladder denote base mulMeaning baseMeaning h13
  have h15 : denote Cryptopals.SchoofPsi7XStage15.value0 = base ^ 6809435526241581698539667844 := by
    rw [Cryptopals.SchoofPsi7XStage15.boundary]
    exact Cryptopals.SchoofPsi7XStage14.ladder denote base mulMeaning baseMeaning h14
  have h16 : denote Cryptopals.SchoofPsi7XStage16.value0 = base ^ 217901936839730614353269371045 := by
    rw [Cryptopals.SchoofPsi7XStage16.boundary]
    exact Cryptopals.SchoofPsi7XStage15.ladder denote base mulMeaning baseMeaning h15
  have h17 : denote Cryptopals.SchoofPsi7XStage17.value0 = base ^ 6972861978871379659304619873468 := by
    rw [Cryptopals.SchoofPsi7XStage17.boundary]
    exact Cryptopals.SchoofPsi7XStage16.ladder denote base mulMeaning baseMeaning h16
  have h18 : denote Cryptopals.SchoofPsi7XStage18.value0 = base ^ 223131583323884149097747835951004 := by
    rw [Cryptopals.SchoofPsi7XStage18.boundary]
    exact Cryptopals.SchoofPsi7XStage17.ladder denote base mulMeaning baseMeaning h17
  have h19 : denote Cryptopals.SchoofPsi7XStage19.value0 = base ^ 3570105333182146385563965375216094 := by
    rw [Cryptopals.SchoofPsi7XStage19.boundary]
    exact Cryptopals.SchoofPsi7XStage18.ladder denote base mulMeaning baseMeaning h18
  have h20 : denote Cryptopals.SchoofPsi7XStage20.value0 = base ^ 114243370661828684338046892006915046 := by
    rw [Cryptopals.SchoofPsi7XStage20.boundary]
    exact Cryptopals.SchoofPsi7XStage19.ladder denote base mulMeaning baseMeaning h19
  have h21 : denote Cryptopals.SchoofPsi7XStage21.value0 = base ^ 1827893930589258949408750272110640765 := by
    rw [Cryptopals.SchoofPsi7XStage21.boundary]
    exact Cryptopals.SchoofPsi7XStage20.ladder denote base mulMeaning baseMeaning h20
  have h22 : denote Cryptopals.SchoofPsi7XStage22.value0 = base ^ 116985211557712572762160017415081008966 := by
    rw [Cryptopals.SchoofPsi7XStage22.boundary]
    exact Cryptopals.SchoofPsi7XStage21.ladder denote base mulMeaning baseMeaning h21
  exact Cryptopals.SchoofPsi7XStage22.ladder denote base mulMeaning baseMeaning h22

theorem yratio_ladder
    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)
    (mulMeaning : ∀ left right,
      denote (Cryptopals.SchoofPsi7PowerCompute.mulMod left right) =
        denote left * denote right)
    (baseMeaning : denote [11279326, 233970423115425145524320034830161922882, 0, 1] = base) :
    denote Cryptopals.SchoofPsi7YRatioStage21.value8 =
      base ^ 116985211557712572762160017415081008966 := by
  have h0 : denote Cryptopals.SchoofPsi7YRatioStage0.value0 = base ^ 1 := by
    simpa only [Cryptopals.SchoofPsi7YRatioStage0.value0, pow_one] using baseMeaning
  have h1 : denote Cryptopals.SchoofPsi7YRatioStage1.value0 = base ^ 88 := by
    rw [Cryptopals.SchoofPsi7YRatioStage1.boundary]
    exact Cryptopals.SchoofPsi7YRatioStage0.ladder denote base mulMeaning baseMeaning h0
  have h2 : denote Cryptopals.SchoofPsi7YRatioStage2.value0 = base ^ 11265 := by
    rw [Cryptopals.SchoofPsi7YRatioStage2.boundary]
    exact Cryptopals.SchoofPsi7YRatioStage1.ladder denote base mulMeaning baseMeaning h1
  have h3 : denote Cryptopals.SchoofPsi7YRatioStage3.value0 = base ^ 720977 := by
    rw [Cryptopals.SchoofPsi7YRatioStage3.boundary]
    exact Cryptopals.SchoofPsi7YRatioStage2.ladder denote base mulMeaning baseMeaning h2
  have h4 : denote Cryptopals.SchoofPsi7YRatioStage4.value0 = base ^ 92285058 := by
    rw [Cryptopals.SchoofPsi7YRatioStage4.boundary]
    exact Cryptopals.SchoofPsi7YRatioStage3.ladder denote base mulMeaning baseMeaning h3
  have h5 : denote Cryptopals.SchoofPsi7YRatioStage5.value0 = base ^ 1476560958 := by
    rw [Cryptopals.SchoofPsi7YRatioStage5.boundary]
    exact Cryptopals.SchoofPsi7YRatioStage4.ladder denote base mulMeaning baseMeaning h4
  have h6 : denote Cryptopals.SchoofPsi7YRatioStage6.value0 = base ^ 94499901324 := by
    rw [Cryptopals.SchoofPsi7YRatioStage6.boundary]
    exact Cryptopals.SchoofPsi7YRatioStage5.ladder denote base mulMeaning baseMeaning h5
  have h7 : denote Cryptopals.SchoofPsi7YRatioStage7.value0 = base ^ 6047993684746 := by
    rw [Cryptopals.SchoofPsi7YRatioStage7.boundary]
    exact Cryptopals.SchoofPsi7YRatioStage6.ladder denote base mulMeaning baseMeaning h6
  have h8 : denote Cryptopals.SchoofPsi7YRatioStage8.value0 = base ^ 387071595823816 := by
    rw [Cryptopals.SchoofPsi7YRatioStage8.boundary]
    exact Cryptopals.SchoofPsi7YRatioStage7.ladder denote base mulMeaning baseMeaning h7
  have h9 : denote Cryptopals.SchoofPsi7YRatioStage9.value0 = base ^ 12386291066362140 := by
    rw [Cryptopals.SchoofPsi7YRatioStage9.boundary]
    exact Cryptopals.SchoofPsi7YRatioStage8.ladder denote base mulMeaning baseMeaning h8
  have h10 : denote Cryptopals.SchoofPsi7YRatioStage10.value0 = base ^ 3170890512988707840 := by
    rw [Cryptopals.SchoofPsi7YRatioStage10.boundary]
    exact Cryptopals.SchoofPsi7YRatioStage9.ladder denote base mulMeaning baseMeaning h9
  have h11 : denote Cryptopals.SchoofPsi7YRatioStage11.value0 = base ^ 101468496415638650932 := by
    rw [Cryptopals.SchoofPsi7YRatioStage11.boundary]
    exact Cryptopals.SchoofPsi7YRatioStage10.ladder denote base mulMeaning baseMeaning h10
  have h12 : denote Cryptopals.SchoofPsi7YRatioStage12.value0 = base ^ 12987967541201747319297 := by
    rw [Cryptopals.SchoofPsi7YRatioStage12.boundary]
    exact Cryptopals.SchoofPsi7YRatioStage11.ladder denote base mulMeaning baseMeaning h11
  have h13 : denote Cryptopals.SchoofPsi7YRatioStage13.value0 = base ^ 831229922636911828435018 := by
    rw [Cryptopals.SchoofPsi7YRatioStage13.boundary]
    exact Cryptopals.SchoofPsi7YRatioStage12.ladder denote base mulMeaning baseMeaning h12
  have h14 : denote Cryptopals.SchoofPsi7YRatioStage14.value0 = base ^ 53198715048762357019841155 := by
    rw [Cryptopals.SchoofPsi7YRatioStage14.boundary]
    exact Cryptopals.SchoofPsi7YRatioStage13.ladder denote base mulMeaning baseMeaning h13
  have h15 : denote Cryptopals.SchoofPsi7YRatioStage15.value0 = base ^ 6809435526241581698539667844 := by
    rw [Cryptopals.SchoofPsi7YRatioStage15.boundary]
    exact Cryptopals.SchoofPsi7YRatioStage14.ladder denote base mulMeaning baseMeaning h14
  have h16 : denote Cryptopals.SchoofPsi7YRatioStage16.value0 = base ^ 217901936839730614353269371045 := by
    rw [Cryptopals.SchoofPsi7YRatioStage16.boundary]
    exact Cryptopals.SchoofPsi7YRatioStage15.ladder denote base mulMeaning baseMeaning h15
  have h17 : denote Cryptopals.SchoofPsi7YRatioStage17.value0 = base ^ 6972861978871379659304619873468 := by
    rw [Cryptopals.SchoofPsi7YRatioStage17.boundary]
    exact Cryptopals.SchoofPsi7YRatioStage16.ladder denote base mulMeaning baseMeaning h16
  have h18 : denote Cryptopals.SchoofPsi7YRatioStage18.value0 = base ^ 223131583323884149097747835951004 := by
    rw [Cryptopals.SchoofPsi7YRatioStage18.boundary]
    exact Cryptopals.SchoofPsi7YRatioStage17.ladder denote base mulMeaning baseMeaning h17
  have h19 : denote Cryptopals.SchoofPsi7YRatioStage19.value0 = base ^ 3570105333182146385563965375216094 := by
    rw [Cryptopals.SchoofPsi7YRatioStage19.boundary]
    exact Cryptopals.SchoofPsi7YRatioStage18.ladder denote base mulMeaning baseMeaning h18
  have h20 : denote Cryptopals.SchoofPsi7YRatioStage20.value0 = base ^ 114243370661828684338046892006915046 := by
    rw [Cryptopals.SchoofPsi7YRatioStage20.boundary]
    exact Cryptopals.SchoofPsi7YRatioStage19.ladder denote base mulMeaning baseMeaning h19
  have h21 : denote Cryptopals.SchoofPsi7YRatioStage21.value0 = base ^ 1827893930589258949408750272110640765 := by
    rw [Cryptopals.SchoofPsi7YRatioStage21.boundary]
    exact Cryptopals.SchoofPsi7YRatioStage20.ladder denote base mulMeaning baseMeaning h20
  exact Cryptopals.SchoofPsi7YRatioStage21.ladder denote base mulMeaning baseMeaning h21

theorem xsquare_ladder
    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)
    (mulMeaning : ∀ left right,
      denote (Cryptopals.SchoofPsi7PowerCompute.mulMod left right) =
        denote left * denote right)
    (baseMeaning : denote [77408001001825206920356556404705610274, 158551236685924235599800472049741254018, 209950955345899186308965473387788316540, 205878014906626448619186453909479984523, 155102537943227577348749565823477036530, 139198205419375532752549425366084379999, 195682941011170313659229962938997494050, 166387832522223683309115689146544401161, 157617313440850977774050813958206320027, 205330159666398846376677016045212725382, 17656375377791588991676090207474335779, 5743608177385788479915225953125862839, 93305013991298111879768604435465620666, 194206601550885045755690754018149042761, 38290286633229398569389693205942979113, 138203803274280022955601901516505285961, 221959753844515797457836860222947612922, 90082026492779267013678428642301641275, 100661516091370913020352973366391344709, 120386942674401527791979500217390657622, 118801953874247981728490597165756702797, 114060983037615042011679658353866919897, 230738066269616868227169519705165814643, 209257476572577654563128305851737914700] = base) :
    denote Cryptopals.SchoofPsi7XSquareStage22.value2 =
      base ^ 233970423115425145524320034830162017933 := by
  have h0 : denote Cryptopals.SchoofPsi7XSquareStage0.value0 = base ^ 1 := by
    simpa only [Cryptopals.SchoofPsi7XSquareStage0.value0, pow_one] using baseMeaning
  have h1 : denote Cryptopals.SchoofPsi7XSquareStage1.value0 = base ^ 88 := by
    rw [Cryptopals.SchoofPsi7XSquareStage1.boundary]
    exact Cryptopals.SchoofPsi7XSquareStage0.ladder denote base mulMeaning baseMeaning h0
  have h2 : denote Cryptopals.SchoofPsi7XSquareStage2.value0 = base ^ 11265 := by
    rw [Cryptopals.SchoofPsi7XSquareStage2.boundary]
    exact Cryptopals.SchoofPsi7XSquareStage1.ladder denote base mulMeaning baseMeaning h1
  have h3 : denote Cryptopals.SchoofPsi7XSquareStage3.value0 = base ^ 720977 := by
    rw [Cryptopals.SchoofPsi7XSquareStage3.boundary]
    exact Cryptopals.SchoofPsi7XSquareStage2.ladder denote base mulMeaning baseMeaning h2
  have h4 : denote Cryptopals.SchoofPsi7XSquareStage4.value0 = base ^ 92285058 := by
    rw [Cryptopals.SchoofPsi7XSquareStage4.boundary]
    exact Cryptopals.SchoofPsi7XSquareStage3.ladder denote base mulMeaning baseMeaning h3
  have h5 : denote Cryptopals.SchoofPsi7XSquareStage5.value0 = base ^ 1476560958 := by
    rw [Cryptopals.SchoofPsi7XSquareStage5.boundary]
    exact Cryptopals.SchoofPsi7XSquareStage4.ladder denote base mulMeaning baseMeaning h4
  have h6 : denote Cryptopals.SchoofPsi7XSquareStage6.value0 = base ^ 94499901324 := by
    rw [Cryptopals.SchoofPsi7XSquareStage6.boundary]
    exact Cryptopals.SchoofPsi7XSquareStage5.ladder denote base mulMeaning baseMeaning h5
  have h7 : denote Cryptopals.SchoofPsi7XSquareStage7.value0 = base ^ 6047993684746 := by
    rw [Cryptopals.SchoofPsi7XSquareStage7.boundary]
    exact Cryptopals.SchoofPsi7XSquareStage6.ladder denote base mulMeaning baseMeaning h6
  have h8 : denote Cryptopals.SchoofPsi7XSquareStage8.value0 = base ^ 387071595823816 := by
    rw [Cryptopals.SchoofPsi7XSquareStage8.boundary]
    exact Cryptopals.SchoofPsi7XSquareStage7.ladder denote base mulMeaning baseMeaning h7
  have h9 : denote Cryptopals.SchoofPsi7XSquareStage9.value0 = base ^ 12386291066362140 := by
    rw [Cryptopals.SchoofPsi7XSquareStage9.boundary]
    exact Cryptopals.SchoofPsi7XSquareStage8.ladder denote base mulMeaning baseMeaning h8
  have h10 : denote Cryptopals.SchoofPsi7XSquareStage10.value0 = base ^ 3170890512988707840 := by
    rw [Cryptopals.SchoofPsi7XSquareStage10.boundary]
    exact Cryptopals.SchoofPsi7XSquareStage9.ladder denote base mulMeaning baseMeaning h9
  have h11 : denote Cryptopals.SchoofPsi7XSquareStage11.value0 = base ^ 101468496415638650932 := by
    rw [Cryptopals.SchoofPsi7XSquareStage11.boundary]
    exact Cryptopals.SchoofPsi7XSquareStage10.ladder denote base mulMeaning baseMeaning h10
  have h12 : denote Cryptopals.SchoofPsi7XSquareStage12.value0 = base ^ 12987967541201747319297 := by
    rw [Cryptopals.SchoofPsi7XSquareStage12.boundary]
    exact Cryptopals.SchoofPsi7XSquareStage11.ladder denote base mulMeaning baseMeaning h11
  have h13 : denote Cryptopals.SchoofPsi7XSquareStage13.value0 = base ^ 831229922636911828435018 := by
    rw [Cryptopals.SchoofPsi7XSquareStage13.boundary]
    exact Cryptopals.SchoofPsi7XSquareStage12.ladder denote base mulMeaning baseMeaning h12
  have h14 : denote Cryptopals.SchoofPsi7XSquareStage14.value0 = base ^ 53198715048762357019841155 := by
    rw [Cryptopals.SchoofPsi7XSquareStage14.boundary]
    exact Cryptopals.SchoofPsi7XSquareStage13.ladder denote base mulMeaning baseMeaning h13
  have h15 : denote Cryptopals.SchoofPsi7XSquareStage15.value0 = base ^ 6809435526241581698539667844 := by
    rw [Cryptopals.SchoofPsi7XSquareStage15.boundary]
    exact Cryptopals.SchoofPsi7XSquareStage14.ladder denote base mulMeaning baseMeaning h14
  have h16 : denote Cryptopals.SchoofPsi7XSquareStage16.value0 = base ^ 217901936839730614353269371045 := by
    rw [Cryptopals.SchoofPsi7XSquareStage16.boundary]
    exact Cryptopals.SchoofPsi7XSquareStage15.ladder denote base mulMeaning baseMeaning h15
  have h17 : denote Cryptopals.SchoofPsi7XSquareStage17.value0 = base ^ 6972861978871379659304619873468 := by
    rw [Cryptopals.SchoofPsi7XSquareStage17.boundary]
    exact Cryptopals.SchoofPsi7XSquareStage16.ladder denote base mulMeaning baseMeaning h16
  have h18 : denote Cryptopals.SchoofPsi7XSquareStage18.value0 = base ^ 223131583323884149097747835951004 := by
    rw [Cryptopals.SchoofPsi7XSquareStage18.boundary]
    exact Cryptopals.SchoofPsi7XSquareStage17.ladder denote base mulMeaning baseMeaning h17
  have h19 : denote Cryptopals.SchoofPsi7XSquareStage19.value0 = base ^ 3570105333182146385563965375216094 := by
    rw [Cryptopals.SchoofPsi7XSquareStage19.boundary]
    exact Cryptopals.SchoofPsi7XSquareStage18.ladder denote base mulMeaning baseMeaning h18
  have h20 : denote Cryptopals.SchoofPsi7XSquareStage20.value0 = base ^ 114243370661828684338046892006915046 := by
    rw [Cryptopals.SchoofPsi7XSquareStage20.boundary]
    exact Cryptopals.SchoofPsi7XSquareStage19.ladder denote base mulMeaning baseMeaning h19
  have h21 : denote Cryptopals.SchoofPsi7XSquareStage21.value0 = base ^ 1827893930589258949408750272110640765 := by
    rw [Cryptopals.SchoofPsi7XSquareStage21.boundary]
    exact Cryptopals.SchoofPsi7XSquareStage20.ladder denote base mulMeaning baseMeaning h20
  have h22 : denote Cryptopals.SchoofPsi7XSquareStage22.value0 = base ^ 116985211557712572762160017415081008966 := by
    rw [Cryptopals.SchoofPsi7XSquareStage22.boundary]
    exact Cryptopals.SchoofPsi7XSquareStage21.ladder denote base mulMeaning baseMeaning h21
  exact Cryptopals.SchoofPsi7XSquareStage22.ladder denote base mulMeaning baseMeaning h22

theorem yconjugate_ladder
    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)
    (mulMeaning : ∀ left right,
      denote (Cryptopals.SchoofPsi7PowerCompute.mulMod left right) =
        denote left * denote right)
    (baseMeaning : denote [58126576529060182638173837630314352116, 154881704659200793809399000521102758485, 64078678543816430895755601629616808193, 62088127826691730365174540823919870300, 179099846632890638426535545824703215906, 63775512942716087283395540969916951258, 223283800714292332182588836900384852098, 39513237380705659603138862290117956490, 89019477921823415940697632321524068802, 163157207649725057811183419726144366898, 78026668972242179299647097767718682767, 158890980259873572951943530435047330562, 217676553001963433323336292531226224361, 25181548830373258523122491398337891163, 166516769645982625917173386038031118898, 71027484136109117306602171890096381983, 180842202897982485607375727524481945565, 114127168290648537349779142827660245909, 212656171518292224438899349791407035362, 18627072626827480727682191053507066186, 107362899103799266631828292159473810059, 174010865974454788965310801530349289749, 95264307359366007333188551036895156791, 163428478486993552412698086905209977604] = base) :
    denote Cryptopals.SchoofPsi7YConjugateStage22.value2 =
      base ^ 233970423115425145524320034830162017933 := by
  have h0 : denote Cryptopals.SchoofPsi7YConjugateStage0.value0 = base ^ 1 := by
    simpa only [Cryptopals.SchoofPsi7YConjugateStage0.value0, pow_one] using baseMeaning
  have h1 : denote Cryptopals.SchoofPsi7YConjugateStage1.value0 = base ^ 88 := by
    rw [Cryptopals.SchoofPsi7YConjugateStage1.boundary]
    exact Cryptopals.SchoofPsi7YConjugateStage0.ladder denote base mulMeaning baseMeaning h0
  have h2 : denote Cryptopals.SchoofPsi7YConjugateStage2.value0 = base ^ 11265 := by
    rw [Cryptopals.SchoofPsi7YConjugateStage2.boundary]
    exact Cryptopals.SchoofPsi7YConjugateStage1.ladder denote base mulMeaning baseMeaning h1
  have h3 : denote Cryptopals.SchoofPsi7YConjugateStage3.value0 = base ^ 720977 := by
    rw [Cryptopals.SchoofPsi7YConjugateStage3.boundary]
    exact Cryptopals.SchoofPsi7YConjugateStage2.ladder denote base mulMeaning baseMeaning h2
  have h4 : denote Cryptopals.SchoofPsi7YConjugateStage4.value0 = base ^ 92285058 := by
    rw [Cryptopals.SchoofPsi7YConjugateStage4.boundary]
    exact Cryptopals.SchoofPsi7YConjugateStage3.ladder denote base mulMeaning baseMeaning h3
  have h5 : denote Cryptopals.SchoofPsi7YConjugateStage5.value0 = base ^ 1476560958 := by
    rw [Cryptopals.SchoofPsi7YConjugateStage5.boundary]
    exact Cryptopals.SchoofPsi7YConjugateStage4.ladder denote base mulMeaning baseMeaning h4
  have h6 : denote Cryptopals.SchoofPsi7YConjugateStage6.value0 = base ^ 94499901324 := by
    rw [Cryptopals.SchoofPsi7YConjugateStage6.boundary]
    exact Cryptopals.SchoofPsi7YConjugateStage5.ladder denote base mulMeaning baseMeaning h5
  have h7 : denote Cryptopals.SchoofPsi7YConjugateStage7.value0 = base ^ 6047993684746 := by
    rw [Cryptopals.SchoofPsi7YConjugateStage7.boundary]
    exact Cryptopals.SchoofPsi7YConjugateStage6.ladder denote base mulMeaning baseMeaning h6
  have h8 : denote Cryptopals.SchoofPsi7YConjugateStage8.value0 = base ^ 387071595823816 := by
    rw [Cryptopals.SchoofPsi7YConjugateStage8.boundary]
    exact Cryptopals.SchoofPsi7YConjugateStage7.ladder denote base mulMeaning baseMeaning h7
  have h9 : denote Cryptopals.SchoofPsi7YConjugateStage9.value0 = base ^ 12386291066362140 := by
    rw [Cryptopals.SchoofPsi7YConjugateStage9.boundary]
    exact Cryptopals.SchoofPsi7YConjugateStage8.ladder denote base mulMeaning baseMeaning h8
  have h10 : denote Cryptopals.SchoofPsi7YConjugateStage10.value0 = base ^ 3170890512988707840 := by
    rw [Cryptopals.SchoofPsi7YConjugateStage10.boundary]
    exact Cryptopals.SchoofPsi7YConjugateStage9.ladder denote base mulMeaning baseMeaning h9
  have h11 : denote Cryptopals.SchoofPsi7YConjugateStage11.value0 = base ^ 101468496415638650932 := by
    rw [Cryptopals.SchoofPsi7YConjugateStage11.boundary]
    exact Cryptopals.SchoofPsi7YConjugateStage10.ladder denote base mulMeaning baseMeaning h10
  have h12 : denote Cryptopals.SchoofPsi7YConjugateStage12.value0 = base ^ 12987967541201747319297 := by
    rw [Cryptopals.SchoofPsi7YConjugateStage12.boundary]
    exact Cryptopals.SchoofPsi7YConjugateStage11.ladder denote base mulMeaning baseMeaning h11
  have h13 : denote Cryptopals.SchoofPsi7YConjugateStage13.value0 = base ^ 831229922636911828435018 := by
    rw [Cryptopals.SchoofPsi7YConjugateStage13.boundary]
    exact Cryptopals.SchoofPsi7YConjugateStage12.ladder denote base mulMeaning baseMeaning h12
  have h14 : denote Cryptopals.SchoofPsi7YConjugateStage14.value0 = base ^ 53198715048762357019841155 := by
    rw [Cryptopals.SchoofPsi7YConjugateStage14.boundary]
    exact Cryptopals.SchoofPsi7YConjugateStage13.ladder denote base mulMeaning baseMeaning h13
  have h15 : denote Cryptopals.SchoofPsi7YConjugateStage15.value0 = base ^ 6809435526241581698539667844 := by
    rw [Cryptopals.SchoofPsi7YConjugateStage15.boundary]
    exact Cryptopals.SchoofPsi7YConjugateStage14.ladder denote base mulMeaning baseMeaning h14
  have h16 : denote Cryptopals.SchoofPsi7YConjugateStage16.value0 = base ^ 217901936839730614353269371045 := by
    rw [Cryptopals.SchoofPsi7YConjugateStage16.boundary]
    exact Cryptopals.SchoofPsi7YConjugateStage15.ladder denote base mulMeaning baseMeaning h15
  have h17 : denote Cryptopals.SchoofPsi7YConjugateStage17.value0 = base ^ 6972861978871379659304619873468 := by
    rw [Cryptopals.SchoofPsi7YConjugateStage17.boundary]
    exact Cryptopals.SchoofPsi7YConjugateStage16.ladder denote base mulMeaning baseMeaning h16
  have h18 : denote Cryptopals.SchoofPsi7YConjugateStage18.value0 = base ^ 223131583323884149097747835951004 := by
    rw [Cryptopals.SchoofPsi7YConjugateStage18.boundary]
    exact Cryptopals.SchoofPsi7YConjugateStage17.ladder denote base mulMeaning baseMeaning h17
  have h19 : denote Cryptopals.SchoofPsi7YConjugateStage19.value0 = base ^ 3570105333182146385563965375216094 := by
    rw [Cryptopals.SchoofPsi7YConjugateStage19.boundary]
    exact Cryptopals.SchoofPsi7YConjugateStage18.ladder denote base mulMeaning baseMeaning h18
  have h20 : denote Cryptopals.SchoofPsi7YConjugateStage20.value0 = base ^ 114243370661828684338046892006915046 := by
    rw [Cryptopals.SchoofPsi7YConjugateStage20.boundary]
    exact Cryptopals.SchoofPsi7YConjugateStage19.ladder denote base mulMeaning baseMeaning h19
  have h21 : denote Cryptopals.SchoofPsi7YConjugateStage21.value0 = base ^ 1827893930589258949408750272110640765 := by
    rw [Cryptopals.SchoofPsi7YConjugateStage21.boundary]
    exact Cryptopals.SchoofPsi7YConjugateStage20.ladder denote base mulMeaning baseMeaning h20
  have h22 : denote Cryptopals.SchoofPsi7YConjugateStage22.value0 = base ^ 116985211557712572762160017415081008966 := by
    rw [Cryptopals.SchoofPsi7YConjugateStage22.boundary]
    exact Cryptopals.SchoofPsi7YConjugateStage21.ladder denote base mulMeaning baseMeaning h21
  exact Cryptopals.SchoofPsi7YConjugateStage22.ladder denote base mulMeaning baseMeaning h22
end Cryptopals.SchoofPsi7PowerStages
