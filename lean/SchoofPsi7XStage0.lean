import SchoofPsi7PowerCompute

/-! Kernel-checked X ladder products 1–8. Generated from the manual quotient route. -/
namespace Cryptopals.SchoofPsi7XStage0
set_option maxRecDepth 8192
set_option maxHeartbeats 0
private def mulMod (left right : List Int) : List Int :=
  Cryptopals.SchoofPsi7PowerCompute.mulMod left right
def value0 : List Int := [0, 1]

def value1 : List Int := [0, 0, 1]
theorem step1 : mulMod value0 value0 = value1 := by
  decide +kernel

def value2 : List Int := [0, 0, 0, 0, 1]
theorem step2 : mulMod value1 value1 = value2 := by
  decide +kernel

def value3 : List Int := [0, 0, 0, 0, 0, 1]
theorem step3 : mulMod value2 [0, 1] = value3 := by
  decide +kernel

def value4 : List Int := [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
theorem step4 : mulMod value3 value3 = value4 := by
  decide +kernel

def value5 : List Int := [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
theorem step5 : mulMod value4 [0, 1] = value5 := by
  decide +kernel

def value6 : List Int := [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
theorem step6 : mulMod value5 value5 = value6 := by
  decide +kernel

def value7 : List Int := [60529128803981373403446952892857779289, 10863019194254677856047507420399027643, 46676426468847468417608481490856639052, 185874163429464772538872292094556343423, 204050707322133369461622402736612830084, 192096332867768256226246254022851797019, 79670490828595886169484647024965557677, 172343745705218223167309574119427890843, 19236572318165835319019176699347267532, 113923029664869388617613654799981409451, 66860915459698307679846485395065424201, 15449894606250859963791488199734792807, 16909635358306752761767338930678646914, 217841129106905438074661400162754337261, 55194861841362458612661931112310755758, 179226464907224490218219954226022958342, 127657814755102253911042704570718386397, 69713266280529920360282513964942148926, 219680586886123414601684454060361373073, 4828704716104937427834320767335785431, 34301781440378381556769257538332066468, 100447308622180982901920496124613485135, 184671606972717513271778366241805435650, 132072091788474615604117255043046592028]
theorem step7 : mulMod value6 value6 = value7 := by
  decide +kernel

def value8 : List Int := [124274821630305534178178496464269847316, 173313865462097572128107532437550284579, 155072943126576386638032249349471654723, 59757388551918345207869183732766851042, 110609754385915942354359369237319060003, 104482473071541206954239653667805625443, 195927410879417866900803784171169976103, 107239097781322341950151809056679226491, 82428714556329818897298362197339732615, 147631069937642739000075969431643186771, 223754816465522533272451003251443114032, 224617771524030716002254074305319057359, 192488135024120843050211846387529867754, 18198909601650160573499967271417193036, 203949701447923543922309163187364846384, 148157393224896386896255892484613602119, 59484222503428728860575483955258383296, 13092461567343794242180629788065760408, 94652762552327862891645143811649969218, 201774729057168502837239383198618061337, 78029301538004428979857952110861343898, 224670644312470072315860464459724458593, 78262964693862926777722078424555443410, 104418135813545394019855954729408610380]
theorem step8 : mulMod value7 value7 = value8 := by
  decide +kernel

theorem ladder
    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)
    (mulMeaning : ∀ left right,
      denote (Cryptopals.SchoofPsi7PowerCompute.mulMod left right) =
        denote left * denote right)
    (baseMeaning : denote [0, 1] = base)
    (start : denote value0 = base ^ 1) :
    denote value8 = base ^ 88 := by
  have h0 := start
  have h1 : denote value1 = base ^ 2 := by
    calc
      denote value1 = denote (Cryptopals.SchoofPsi7PowerCompute.mulMod value0 value0) :=
        (congrArg denote step1).symm
      _ = denote value0 * denote value0 := mulMeaning value0 value0
      _ = base ^ 1 * base ^ 1 := by rw [h0]
      _ = base ^ 2 := by
        calc
          _ = base ^ (1 + 1) := (pow_add base 1 1).symm
          _ = base ^ 2 := by rfl
  have h2 : denote value2 = base ^ 4 := by
    calc
      denote value2 = denote (Cryptopals.SchoofPsi7PowerCompute.mulMod value1 value1) :=
        (congrArg denote step2).symm
      _ = denote value1 * denote value1 := mulMeaning value1 value1
      _ = base ^ 2 * base ^ 2 := by rw [h1]
      _ = base ^ 4 := by
        calc
          _ = base ^ (2 + 2) := (pow_add base 2 2).symm
          _ = base ^ 4 := by rfl
  have h3 : denote value3 = base ^ 5 := by
    calc
      denote value3 = denote (Cryptopals.SchoofPsi7PowerCompute.mulMod value2 [0, 1]) :=
        (congrArg denote step3).symm
      _ = denote value2 * denote [0, 1] := mulMeaning value2 [0, 1]
      _ = base ^ 4 * base := by rw [h2, baseMeaning]
      _ = base ^ 5 := by
        calc
          _ = base ^ (4 + 1) := (pow_succ base 4).symm
          _ = base ^ 5 := by rfl
  have h4 : denote value4 = base ^ 10 := by
    calc
      denote value4 = denote (Cryptopals.SchoofPsi7PowerCompute.mulMod value3 value3) :=
        (congrArg denote step4).symm
      _ = denote value3 * denote value3 := mulMeaning value3 value3
      _ = base ^ 5 * base ^ 5 := by rw [h3]
      _ = base ^ 10 := by
        calc
          _ = base ^ (5 + 5) := (pow_add base 5 5).symm
          _ = base ^ 10 := by rfl
  have h5 : denote value5 = base ^ 11 := by
    calc
      denote value5 = denote (Cryptopals.SchoofPsi7PowerCompute.mulMod value4 [0, 1]) :=
        (congrArg denote step5).symm
      _ = denote value4 * denote [0, 1] := mulMeaning value4 [0, 1]
      _ = base ^ 10 * base := by rw [h4, baseMeaning]
      _ = base ^ 11 := by
        calc
          _ = base ^ (10 + 1) := (pow_succ base 10).symm
          _ = base ^ 11 := by rfl
  have h6 : denote value6 = base ^ 22 := by
    calc
      denote value6 = denote (Cryptopals.SchoofPsi7PowerCompute.mulMod value5 value5) :=
        (congrArg denote step6).symm
      _ = denote value5 * denote value5 := mulMeaning value5 value5
      _ = base ^ 11 * base ^ 11 := by rw [h5]
      _ = base ^ 22 := by
        calc
          _ = base ^ (11 + 11) := (pow_add base 11 11).symm
          _ = base ^ 22 := by rfl
  have h7 : denote value7 = base ^ 44 := by
    calc
      denote value7 = denote (Cryptopals.SchoofPsi7PowerCompute.mulMod value6 value6) :=
        (congrArg denote step7).symm
      _ = denote value6 * denote value6 := mulMeaning value6 value6
      _ = base ^ 22 * base ^ 22 := by rw [h6]
      _ = base ^ 44 := by
        calc
          _ = base ^ (22 + 22) := (pow_add base 22 22).symm
          _ = base ^ 44 := by rfl
  have h8 : denote value8 = base ^ 88 := by
    calc
      denote value8 = denote (Cryptopals.SchoofPsi7PowerCompute.mulMod value7 value7) :=
        (congrArg denote step8).symm
      _ = denote value7 * denote value7 := mulMeaning value7 value7
      _ = base ^ 44 * base ^ 44 := by rw [h7]
      _ = base ^ 88 := by
        calc
          _ = base ^ (44 + 44) := (pow_add base 44 44).symm
          _ = base ^ 88 := by rfl
  exact h8

end Cryptopals.SchoofPsi7XStage0
