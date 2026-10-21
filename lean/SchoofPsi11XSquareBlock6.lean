import SchoofPsi11XSquareStage96
import SchoofPsi11XSquareStage97
import SchoofPsi11XSquareStage98
import SchoofPsi11XSquareStage99
import SchoofPsi11XSquareStage100
import SchoofPsi11XSquareStage101
import SchoofPsi11XSquareStage102
import SchoofPsi11XSquareStage103
import SchoofPsi11XSquareStage104
import SchoofPsi11XSquareStage105
import SchoofPsi11XSquareStage106
import SchoofPsi11XSquareStage107
import SchoofPsi11XSquareStage108
import SchoofPsi11XSquareStage109
import SchoofPsi11XSquareStage110
import SchoofPsi11XSquareStage111

namespace Cryptopals.SchoofPsi11XSquareBlock6
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem ladder
    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)
    (mulMeaning : ∀ left right,
      denote (Cryptopals.SchoofPsi11FastProof.mulMod left right) =
        denote left * denote right)
    (baseMeaning : denote [214940536139680790693558121877564782993, 94836507151642201139395315528215869272, 27540341519991386851901547006673366887, 207418817016737075955550307507455050846, 9695573674400380616215785019987893418, 116161627791882888555128776744446374233, 135313151875597307272903305644955207661, 79438070392039916980103770987415347325, 157366506276475853717450128114558149764, 206991097818901251080256067736885209842, 163604935211070670143234992473120368291, 200773720521737918118846446591347621512, 141574853686735039324227618367622734960, 88449705437844798445412185740699151075, 194982253958404976238890889081430754410, 104941072179225919597472360938734007002, 101385638350948503238384211216930272064, 122479584918129586366270129430397101097, 89097688049894561411811902702751607951, 136946623755505492326451276887220429608, 15847843214008447842472608204190668179, 186555037154611824167295721413454918540, 141631910185138160713213827114322500874, 57922403588012317501326511382062132037, 227297430528955342910042191270749613621, 216793295443522489257370184597191012657, 222767578938913933455599079406034382331, 99807853318862962157844619505603582466, 184362956774490612555691429047013217773, 91840758219675587920909398627666394106, 29296934204080750551130157123653456181, 52272048365707053285382180731554998527, 161880835737089023781724972225210107456, 115081323494064815766080736710494580810, 55317191763347674746310590750990634776, 42542649357748105767385526706895766125, 56821931357204152312590420676905889302, 27088480625596628045797734685136269181, 90659902308105126927238730014798259938, 229040740103188426104475777871794830499, 124407313227392863479685166436005079715, 108005171026471616743876670872526734589, 103276578070907646477707168654222083474, 163019555599967625231907988784766366207, 84072000543368884751321334766739538515, 232306871370069411243875650451327838451, 231521439317187509160400850780747400459, 95779120156753174923811261581368326154, 2921038475194752120924441715463404724, 76022493045115111825800268762830160733, 79100368323916954911279821204956528502, 69230041628749645245661679906204647400, 63442628923130524506142901406341263929, 179315295400651150597377986772398738360, 207229645869659021986517963865122729893, 163280763895688159448169334445021627052, 99311440714783766331430114160626884743, 116517919591096470659098370536471564490, 39697505469744256803247060585704901286, 115420002424841242211115821502207248128] = base)
    (start : denote Cryptopals.SchoofPsi11XSquareStage96.value0 = base ^ 12987967541201747319297) :
    denote Cryptopals.SchoofPsi11XSquareStage111.value1 =
      base ^ 53198715048762357019841155 := by
  have h0 := start
  have boundary1 : Cryptopals.SchoofPsi11XSquareStage97.value0 = Cryptopals.SchoofPsi11XSquareStage96.value1 := by decide
  have h1 : denote Cryptopals.SchoofPsi11XSquareStage97.value0 = base ^ 25975935082403494638594 := by
    rw [boundary1]
    exact Cryptopals.SchoofPsi11XSquareStage96.ladder denote base mulMeaning baseMeaning h0
  have boundary2 : Cryptopals.SchoofPsi11XSquareStage98.value0 = Cryptopals.SchoofPsi11XSquareStage97.value1 := by decide
  have h2 : denote Cryptopals.SchoofPsi11XSquareStage98.value0 = base ^ 51951870164806989277188 := by
    rw [boundary2]
    exact Cryptopals.SchoofPsi11XSquareStage97.ladder denote base mulMeaning baseMeaning h1
  have boundary3 : Cryptopals.SchoofPsi11XSquareStage99.value0 = Cryptopals.SchoofPsi11XSquareStage98.value1 := by decide
  have h3 : denote Cryptopals.SchoofPsi11XSquareStage99.value0 = base ^ 103903740329613978554376 := by
    rw [boundary3]
    exact Cryptopals.SchoofPsi11XSquareStage98.ladder denote base mulMeaning baseMeaning h2
  have boundary4 : Cryptopals.SchoofPsi11XSquareStage100.value0 = Cryptopals.SchoofPsi11XSquareStage99.value1 := by decide
  have h4 : denote Cryptopals.SchoofPsi11XSquareStage100.value0 = base ^ 103903740329613978554377 := by
    rw [boundary4]
    exact Cryptopals.SchoofPsi11XSquareStage99.ladder denote base mulMeaning baseMeaning h3
  have boundary5 : Cryptopals.SchoofPsi11XSquareStage101.value0 = Cryptopals.SchoofPsi11XSquareStage100.value1 := by decide
  have h5 : denote Cryptopals.SchoofPsi11XSquareStage101.value0 = base ^ 207807480659227957108754 := by
    rw [boundary5]
    exact Cryptopals.SchoofPsi11XSquareStage100.ladder denote base mulMeaning baseMeaning h4
  have boundary6 : Cryptopals.SchoofPsi11XSquareStage102.value0 = Cryptopals.SchoofPsi11XSquareStage101.value1 := by decide
  have h6 : denote Cryptopals.SchoofPsi11XSquareStage102.value0 = base ^ 415614961318455914217508 := by
    rw [boundary6]
    exact Cryptopals.SchoofPsi11XSquareStage101.ladder denote base mulMeaning baseMeaning h5
  have boundary7 : Cryptopals.SchoofPsi11XSquareStage103.value0 = Cryptopals.SchoofPsi11XSquareStage102.value1 := by decide
  have h7 : denote Cryptopals.SchoofPsi11XSquareStage103.value0 = base ^ 415614961318455914217509 := by
    rw [boundary7]
    exact Cryptopals.SchoofPsi11XSquareStage102.ladder denote base mulMeaning baseMeaning h6
  have boundary8 : Cryptopals.SchoofPsi11XSquareStage104.value0 = Cryptopals.SchoofPsi11XSquareStage103.value1 := by decide
  have h8 : denote Cryptopals.SchoofPsi11XSquareStage104.value0 = base ^ 831229922636911828435018 := by
    rw [boundary8]
    exact Cryptopals.SchoofPsi11XSquareStage103.ladder denote base mulMeaning baseMeaning h7
  have boundary9 : Cryptopals.SchoofPsi11XSquareStage105.value0 = Cryptopals.SchoofPsi11XSquareStage104.value1 := by decide
  have h9 : denote Cryptopals.SchoofPsi11XSquareStage105.value0 = base ^ 1662459845273823656870036 := by
    rw [boundary9]
    exact Cryptopals.SchoofPsi11XSquareStage104.ladder denote base mulMeaning baseMeaning h8
  have boundary10 : Cryptopals.SchoofPsi11XSquareStage106.value0 = Cryptopals.SchoofPsi11XSquareStage105.value1 := by decide
  have h10 : denote Cryptopals.SchoofPsi11XSquareStage106.value0 = base ^ 3324919690547647313740072 := by
    rw [boundary10]
    exact Cryptopals.SchoofPsi11XSquareStage105.ladder denote base mulMeaning baseMeaning h9
  have boundary11 : Cryptopals.SchoofPsi11XSquareStage107.value0 = Cryptopals.SchoofPsi11XSquareStage106.value1 := by decide
  have h11 : denote Cryptopals.SchoofPsi11XSquareStage107.value0 = base ^ 6649839381095294627480144 := by
    rw [boundary11]
    exact Cryptopals.SchoofPsi11XSquareStage106.ladder denote base mulMeaning baseMeaning h10
  have boundary12 : Cryptopals.SchoofPsi11XSquareStage108.value0 = Cryptopals.SchoofPsi11XSquareStage107.value1 := by decide
  have h12 : denote Cryptopals.SchoofPsi11XSquareStage108.value0 = base ^ 13299678762190589254960288 := by
    rw [boundary12]
    exact Cryptopals.SchoofPsi11XSquareStage107.ladder denote base mulMeaning baseMeaning h11
  have boundary13 : Cryptopals.SchoofPsi11XSquareStage109.value0 = Cryptopals.SchoofPsi11XSquareStage108.value1 := by decide
  have h13 : denote Cryptopals.SchoofPsi11XSquareStage109.value0 = base ^ 26599357524381178509920576 := by
    rw [boundary13]
    exact Cryptopals.SchoofPsi11XSquareStage108.ladder denote base mulMeaning baseMeaning h12
  have boundary14 : Cryptopals.SchoofPsi11XSquareStage110.value0 = Cryptopals.SchoofPsi11XSquareStage109.value1 := by decide
  have h14 : denote Cryptopals.SchoofPsi11XSquareStage110.value0 = base ^ 26599357524381178509920577 := by
    rw [boundary14]
    exact Cryptopals.SchoofPsi11XSquareStage109.ladder denote base mulMeaning baseMeaning h13
  have boundary15 : Cryptopals.SchoofPsi11XSquareStage111.value0 = Cryptopals.SchoofPsi11XSquareStage110.value1 := by decide
  have h15 : denote Cryptopals.SchoofPsi11XSquareStage111.value0 = base ^ 53198715048762357019841154 := by
    rw [boundary15]
    exact Cryptopals.SchoofPsi11XSquareStage110.ladder denote base mulMeaning baseMeaning h14
  exact Cryptopals.SchoofPsi11XSquareStage111.ladder denote base mulMeaning baseMeaning h15
end Cryptopals.SchoofPsi11XSquareBlock6
