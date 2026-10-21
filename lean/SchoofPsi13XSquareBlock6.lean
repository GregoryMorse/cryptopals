import SchoofPsi13XSquareStage96
import SchoofPsi13XSquareStage97
import SchoofPsi13XSquareStage98
import SchoofPsi13XSquareStage99
import SchoofPsi13XSquareStage100
import SchoofPsi13XSquareStage101
import SchoofPsi13XSquareStage102
import SchoofPsi13XSquareStage103
import SchoofPsi13XSquareStage104
import SchoofPsi13XSquareStage105
import SchoofPsi13XSquareStage106
import SchoofPsi13XSquareStage107
import SchoofPsi13XSquareStage108
import SchoofPsi13XSquareStage109
import SchoofPsi13XSquareStage110
import SchoofPsi13XSquareStage111

namespace Cryptopals.SchoofPsi13XSquareBlock6
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem ladder
    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)
    (mulMeaning : ∀ left right,
      denote (Cryptopals.SchoofPsi13FastProof.mulMod left right) =
        denote left * denote right)
    (baseMeaning : denote [222864283998641267361610926498219346114, 97477088752743603621994128487715646426, 110593943190249480941425293530996871208, 10531364249948014245970821520467411760, 94416796547796092317875487024797044952, 225018231299396147380614191048507016600, 24818404935957013151942319486721571103, 232272198378858581578748269844768791500, 94385928356051309944588986202139811196, 23192840518889576897321559235469073594, 162005276462457664330530749648787222459, 477871583260582223057459833673191444, 165081527848649434676975664831552082501, 173085402392101339765577234183084775315, 201785231347939032799080595432140903118, 125109892287872752358117884563141379480, 18469439810037894352477831199223852830, 5317908286210455826760938488333741162, 21470937635089045959139013768244821067, 154088461530587190559657542458286146027, 189355002299506586229757007358066097994, 81611698160571439640693424386888800545, 179893672705974541223598924312891158151, 225074085754594966707690963096661469089, 207475376728240209459172774277145943508, 178413836093573778756253666472076969446, 45422195885682097970917635167024231279, 162237682708636234600200139115101357129, 213770391868717371659211282359466243448, 47613441601415884066478734132724107677, 131510061262550886625051233178975291738, 54646987725193235817199023138435522373, 35324855779912036526312718746032079788, 204886269517122011022115543446264797583, 164900842058693499428266475686525291774, 216310440399838644204643724544486193039, 130429118879314483456732372373936164380, 47636145749995996531954341089939706222, 120952214346775782667161289854080136893, 107728261589390147565030573486921968881, 151834219714010495256822077451758668168, 35619221872548911068770868926713780254, 229015663447368941331798786240055147543, 171630087750100206956387830005226628958, 131259358756680362702568916743493159595, 73281790632175226818517052759160677344, 157083305026240770640932115271827907272, 121066454886567157027553181946713438391, 74817560564317791868070204183820879848, 5695439380633450308984117322813692331, 73403436580967197842220177207314069801, 33852357499652815482147500752678190496, 101251791157975860852557032360531777651, 163098164196759830851164761605085206667, 161166322543046595159622233478351992163, 195964789244489321835718569953186640276, 225303978502509530893405015993842653983, 178598822256131734152256462854099135923, 59688709321888615468668626473642075643, 165513519357227254807156159719174287593, 143813368389080252190723829779569115250, 222846463087610116317794924490865187247, 39805656467977792939277816331094768395, 116193537592264809418494657837287031996, 104769625245125130032617558381659311851, 87600205246061193252837240369238400790, 12455832147104991012312255281441041434, 175709549903944621242135230184872903402, 84547598482321658709116516691135106255, 77026182381188627870189518815089460373, 167666825520077383813166353780296055781, 172364696394113014026877402278649727243, 133633138271127927060545911611761602743, 66993951592135719337473585982376523341, 51056083082646007772838592873660616926, 136030771589256572279501563774529564407, 72218807820344350599433083857350544716, 133927888444750838409678994509489117175, 61641667654334260907370785143492967881, 84901215022928856863138139283989714429, 190632442623173686689085300157480887122, 154027437798507451538854561152430514629, 47746612345577320072090343819254384586, 190053620456664760955130308396933565798] = base)
    (start : denote Cryptopals.SchoofPsi13XSquareStage96.value0 = base ^ 12987967541201747319297) :
    denote Cryptopals.SchoofPsi13XSquareStage111.value1 =
      base ^ 53198715048762357019841155 := by
  have h0 := start
  have boundary1 : Cryptopals.SchoofPsi13XSquareStage97.value0 = Cryptopals.SchoofPsi13XSquareStage96.value1 := by decide
  have h1 : denote Cryptopals.SchoofPsi13XSquareStage97.value0 = base ^ 25975935082403494638594 := by
    rw [boundary1]
    exact Cryptopals.SchoofPsi13XSquareStage96.ladder denote base mulMeaning baseMeaning h0
  have boundary2 : Cryptopals.SchoofPsi13XSquareStage98.value0 = Cryptopals.SchoofPsi13XSquareStage97.value1 := by decide
  have h2 : denote Cryptopals.SchoofPsi13XSquareStage98.value0 = base ^ 51951870164806989277188 := by
    rw [boundary2]
    exact Cryptopals.SchoofPsi13XSquareStage97.ladder denote base mulMeaning baseMeaning h1
  have boundary3 : Cryptopals.SchoofPsi13XSquareStage99.value0 = Cryptopals.SchoofPsi13XSquareStage98.value1 := by decide
  have h3 : denote Cryptopals.SchoofPsi13XSquareStage99.value0 = base ^ 103903740329613978554376 := by
    rw [boundary3]
    exact Cryptopals.SchoofPsi13XSquareStage98.ladder denote base mulMeaning baseMeaning h2
  have boundary4 : Cryptopals.SchoofPsi13XSquareStage100.value0 = Cryptopals.SchoofPsi13XSquareStage99.value1 := by decide
  have h4 : denote Cryptopals.SchoofPsi13XSquareStage100.value0 = base ^ 103903740329613978554377 := by
    rw [boundary4]
    exact Cryptopals.SchoofPsi13XSquareStage99.ladder denote base mulMeaning baseMeaning h3
  have boundary5 : Cryptopals.SchoofPsi13XSquareStage101.value0 = Cryptopals.SchoofPsi13XSquareStage100.value1 := by decide
  have h5 : denote Cryptopals.SchoofPsi13XSquareStage101.value0 = base ^ 207807480659227957108754 := by
    rw [boundary5]
    exact Cryptopals.SchoofPsi13XSquareStage100.ladder denote base mulMeaning baseMeaning h4
  have boundary6 : Cryptopals.SchoofPsi13XSquareStage102.value0 = Cryptopals.SchoofPsi13XSquareStage101.value1 := by decide
  have h6 : denote Cryptopals.SchoofPsi13XSquareStage102.value0 = base ^ 415614961318455914217508 := by
    rw [boundary6]
    exact Cryptopals.SchoofPsi13XSquareStage101.ladder denote base mulMeaning baseMeaning h5
  have boundary7 : Cryptopals.SchoofPsi13XSquareStage103.value0 = Cryptopals.SchoofPsi13XSquareStage102.value1 := by decide
  have h7 : denote Cryptopals.SchoofPsi13XSquareStage103.value0 = base ^ 415614961318455914217509 := by
    rw [boundary7]
    exact Cryptopals.SchoofPsi13XSquareStage102.ladder denote base mulMeaning baseMeaning h6
  have boundary8 : Cryptopals.SchoofPsi13XSquareStage104.value0 = Cryptopals.SchoofPsi13XSquareStage103.value1 := by decide
  have h8 : denote Cryptopals.SchoofPsi13XSquareStage104.value0 = base ^ 831229922636911828435018 := by
    rw [boundary8]
    exact Cryptopals.SchoofPsi13XSquareStage103.ladder denote base mulMeaning baseMeaning h7
  have boundary9 : Cryptopals.SchoofPsi13XSquareStage105.value0 = Cryptopals.SchoofPsi13XSquareStage104.value1 := by decide
  have h9 : denote Cryptopals.SchoofPsi13XSquareStage105.value0 = base ^ 1662459845273823656870036 := by
    rw [boundary9]
    exact Cryptopals.SchoofPsi13XSquareStage104.ladder denote base mulMeaning baseMeaning h8
  have boundary10 : Cryptopals.SchoofPsi13XSquareStage106.value0 = Cryptopals.SchoofPsi13XSquareStage105.value1 := by decide
  have h10 : denote Cryptopals.SchoofPsi13XSquareStage106.value0 = base ^ 3324919690547647313740072 := by
    rw [boundary10]
    exact Cryptopals.SchoofPsi13XSquareStage105.ladder denote base mulMeaning baseMeaning h9
  have boundary11 : Cryptopals.SchoofPsi13XSquareStage107.value0 = Cryptopals.SchoofPsi13XSquareStage106.value1 := by decide
  have h11 : denote Cryptopals.SchoofPsi13XSquareStage107.value0 = base ^ 6649839381095294627480144 := by
    rw [boundary11]
    exact Cryptopals.SchoofPsi13XSquareStage106.ladder denote base mulMeaning baseMeaning h10
  have boundary12 : Cryptopals.SchoofPsi13XSquareStage108.value0 = Cryptopals.SchoofPsi13XSquareStage107.value1 := by decide
  have h12 : denote Cryptopals.SchoofPsi13XSquareStage108.value0 = base ^ 13299678762190589254960288 := by
    rw [boundary12]
    exact Cryptopals.SchoofPsi13XSquareStage107.ladder denote base mulMeaning baseMeaning h11
  have boundary13 : Cryptopals.SchoofPsi13XSquareStage109.value0 = Cryptopals.SchoofPsi13XSquareStage108.value1 := by decide
  have h13 : denote Cryptopals.SchoofPsi13XSquareStage109.value0 = base ^ 26599357524381178509920576 := by
    rw [boundary13]
    exact Cryptopals.SchoofPsi13XSquareStage108.ladder denote base mulMeaning baseMeaning h12
  have boundary14 : Cryptopals.SchoofPsi13XSquareStage110.value0 = Cryptopals.SchoofPsi13XSquareStage109.value1 := by decide
  have h14 : denote Cryptopals.SchoofPsi13XSquareStage110.value0 = base ^ 26599357524381178509920577 := by
    rw [boundary14]
    exact Cryptopals.SchoofPsi13XSquareStage109.ladder denote base mulMeaning baseMeaning h13
  have boundary15 : Cryptopals.SchoofPsi13XSquareStage111.value0 = Cryptopals.SchoofPsi13XSquareStage110.value1 := by decide
  have h15 : denote Cryptopals.SchoofPsi13XSquareStage111.value0 = base ^ 53198715048762357019841154 := by
    rw [boundary15]
    exact Cryptopals.SchoofPsi13XSquareStage110.ladder denote base mulMeaning baseMeaning h14
  exact Cryptopals.SchoofPsi13XSquareStage111.ladder denote base mulMeaning baseMeaning h15
end Cryptopals.SchoofPsi13XSquareBlock6
