import SchoofPsi11XSquareStage128
import SchoofPsi11XSquareStage129
import SchoofPsi11XSquareStage130
import SchoofPsi11XSquareStage131
import SchoofPsi11XSquareStage132
import SchoofPsi11XSquareStage133
import SchoofPsi11XSquareStage134
import SchoofPsi11XSquareStage135
import SchoofPsi11XSquareStage136
import SchoofPsi11XSquareStage137
import SchoofPsi11XSquareStage138
import SchoofPsi11XSquareStage139
import SchoofPsi11XSquareStage140
import SchoofPsi11XSquareStage141
import SchoofPsi11XSquareStage142
import SchoofPsi11XSquareStage143

namespace Cryptopals.SchoofPsi11XSquareBlock8
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem ladder
    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)
    (mulMeaning : ∀ left right,
      denote (Cryptopals.SchoofPsi11FastProof.mulMod left right) =
        denote left * denote right)
    (baseMeaning : denote [214940536139680790693558121877564782993, 94836507151642201139395315528215869272, 27540341519991386851901547006673366887, 207418817016737075955550307507455050846, 9695573674400380616215785019987893418, 116161627791882888555128776744446374233, 135313151875597307272903305644955207661, 79438070392039916980103770987415347325, 157366506276475853717450128114558149764, 206991097818901251080256067736885209842, 163604935211070670143234992473120368291, 200773720521737918118846446591347621512, 141574853686735039324227618367622734960, 88449705437844798445412185740699151075, 194982253958404976238890889081430754410, 104941072179225919597472360938734007002, 101385638350948503238384211216930272064, 122479584918129586366270129430397101097, 89097688049894561411811902702751607951, 136946623755505492326451276887220429608, 15847843214008447842472608204190668179, 186555037154611824167295721413454918540, 141631910185138160713213827114322500874, 57922403588012317501326511382062132037, 227297430528955342910042191270749613621, 216793295443522489257370184597191012657, 222767578938913933455599079406034382331, 99807853318862962157844619505603582466, 184362956774490612555691429047013217773, 91840758219675587920909398627666394106, 29296934204080750551130157123653456181, 52272048365707053285382180731554998527, 161880835737089023781724972225210107456, 115081323494064815766080736710494580810, 55317191763347674746310590750990634776, 42542649357748105767385526706895766125, 56821931357204152312590420676905889302, 27088480625596628045797734685136269181, 90659902308105126927238730014798259938, 229040740103188426104475777871794830499, 124407313227392863479685166436005079715, 108005171026471616743876670872526734589, 103276578070907646477707168654222083474, 163019555599967625231907988784766366207, 84072000543368884751321334766739538515, 232306871370069411243875650451327838451, 231521439317187509160400850780747400459, 95779120156753174923811261581368326154, 2921038475194752120924441715463404724, 76022493045115111825800268762830160733, 79100368323916954911279821204956528502, 69230041628749645245661679906204647400, 63442628923130524506142901406341263929, 179315295400651150597377986772398738360, 207229645869659021986517963865122729893, 163280763895688159448169334445021627052, 99311440714783766331430114160626884743, 116517919591096470659098370536471564490, 39697505469744256803247060585704901286, 115420002424841242211115821502207248128] = base)
    (start : denote Cryptopals.SchoofPsi11XSquareStage128.value0 = base ^ 217901936839730614353269371045) :
    denote Cryptopals.SchoofPsi11XSquareStage143.value1 =
      base ^ 223131583323884149097747835951004 := by
  have h0 := start
  have boundary1 : Cryptopals.SchoofPsi11XSquareStage129.value0 = Cryptopals.SchoofPsi11XSquareStage128.value1 := by decide
  have h1 : denote Cryptopals.SchoofPsi11XSquareStage129.value0 = base ^ 435803873679461228706538742090 := by
    rw [boundary1]
    exact Cryptopals.SchoofPsi11XSquareStage128.ladder denote base mulMeaning baseMeaning h0
  have boundary2 : Cryptopals.SchoofPsi11XSquareStage130.value0 = Cryptopals.SchoofPsi11XSquareStage129.value1 := by decide
  have h2 : denote Cryptopals.SchoofPsi11XSquareStage130.value0 = base ^ 435803873679461228706538742091 := by
    rw [boundary2]
    exact Cryptopals.SchoofPsi11XSquareStage129.ladder denote base mulMeaning baseMeaning h1
  have boundary3 : Cryptopals.SchoofPsi11XSquareStage131.value0 = Cryptopals.SchoofPsi11XSquareStage130.value1 := by decide
  have h3 : denote Cryptopals.SchoofPsi11XSquareStage131.value0 = base ^ 871607747358922457413077484182 := by
    rw [boundary3]
    exact Cryptopals.SchoofPsi11XSquareStage130.ladder denote base mulMeaning baseMeaning h2
  have boundary4 : Cryptopals.SchoofPsi11XSquareStage132.value0 = Cryptopals.SchoofPsi11XSquareStage131.value1 := by decide
  have h4 : denote Cryptopals.SchoofPsi11XSquareStage132.value0 = base ^ 871607747358922457413077484183 := by
    rw [boundary4]
    exact Cryptopals.SchoofPsi11XSquareStage131.ladder denote base mulMeaning baseMeaning h3
  have boundary5 : Cryptopals.SchoofPsi11XSquareStage133.value0 = Cryptopals.SchoofPsi11XSquareStage132.value1 := by decide
  have h5 : denote Cryptopals.SchoofPsi11XSquareStage133.value0 = base ^ 1743215494717844914826154968366 := by
    rw [boundary5]
    exact Cryptopals.SchoofPsi11XSquareStage132.ladder denote base mulMeaning baseMeaning h4
  have boundary6 : Cryptopals.SchoofPsi11XSquareStage134.value0 = Cryptopals.SchoofPsi11XSquareStage133.value1 := by decide
  have h6 : denote Cryptopals.SchoofPsi11XSquareStage134.value0 = base ^ 1743215494717844914826154968367 := by
    rw [boundary6]
    exact Cryptopals.SchoofPsi11XSquareStage133.ladder denote base mulMeaning baseMeaning h5
  have boundary7 : Cryptopals.SchoofPsi11XSquareStage135.value0 = Cryptopals.SchoofPsi11XSquareStage134.value1 := by decide
  have h7 : denote Cryptopals.SchoofPsi11XSquareStage135.value0 = base ^ 3486430989435689829652309936734 := by
    rw [boundary7]
    exact Cryptopals.SchoofPsi11XSquareStage134.ladder denote base mulMeaning baseMeaning h6
  have boundary8 : Cryptopals.SchoofPsi11XSquareStage136.value0 = Cryptopals.SchoofPsi11XSquareStage135.value1 := by decide
  have h8 : denote Cryptopals.SchoofPsi11XSquareStage136.value0 = base ^ 6972861978871379659304619873468 := by
    rw [boundary8]
    exact Cryptopals.SchoofPsi11XSquareStage135.ladder denote base mulMeaning baseMeaning h7
  have boundary9 : Cryptopals.SchoofPsi11XSquareStage137.value0 = Cryptopals.SchoofPsi11XSquareStage136.value1 := by decide
  have h9 : denote Cryptopals.SchoofPsi11XSquareStage137.value0 = base ^ 13945723957742759318609239746936 := by
    rw [boundary9]
    exact Cryptopals.SchoofPsi11XSquareStage136.ladder denote base mulMeaning baseMeaning h8
  have boundary10 : Cryptopals.SchoofPsi11XSquareStage138.value0 = Cryptopals.SchoofPsi11XSquareStage137.value1 := by decide
  have h10 : denote Cryptopals.SchoofPsi11XSquareStage138.value0 = base ^ 13945723957742759318609239746937 := by
    rw [boundary10]
    exact Cryptopals.SchoofPsi11XSquareStage137.ladder denote base mulMeaning baseMeaning h9
  have boundary11 : Cryptopals.SchoofPsi11XSquareStage139.value0 = Cryptopals.SchoofPsi11XSquareStage138.value1 := by decide
  have h11 : denote Cryptopals.SchoofPsi11XSquareStage139.value0 = base ^ 27891447915485518637218479493874 := by
    rw [boundary11]
    exact Cryptopals.SchoofPsi11XSquareStage138.ladder denote base mulMeaning baseMeaning h10
  have boundary12 : Cryptopals.SchoofPsi11XSquareStage140.value0 = Cryptopals.SchoofPsi11XSquareStage139.value1 := by decide
  have h12 : denote Cryptopals.SchoofPsi11XSquareStage140.value0 = base ^ 27891447915485518637218479493875 := by
    rw [boundary12]
    exact Cryptopals.SchoofPsi11XSquareStage139.ladder denote base mulMeaning baseMeaning h11
  have boundary13 : Cryptopals.SchoofPsi11XSquareStage141.value0 = Cryptopals.SchoofPsi11XSquareStage140.value1 := by decide
  have h13 : denote Cryptopals.SchoofPsi11XSquareStage141.value0 = base ^ 55782895830971037274436958987750 := by
    rw [boundary13]
    exact Cryptopals.SchoofPsi11XSquareStage140.ladder denote base mulMeaning baseMeaning h12
  have boundary14 : Cryptopals.SchoofPsi11XSquareStage142.value0 = Cryptopals.SchoofPsi11XSquareStage141.value1 := by decide
  have h14 : denote Cryptopals.SchoofPsi11XSquareStage142.value0 = base ^ 55782895830971037274436958987751 := by
    rw [boundary14]
    exact Cryptopals.SchoofPsi11XSquareStage141.ladder denote base mulMeaning baseMeaning h13
  have boundary15 : Cryptopals.SchoofPsi11XSquareStage143.value0 = Cryptopals.SchoofPsi11XSquareStage142.value1 := by decide
  have h15 : denote Cryptopals.SchoofPsi11XSquareStage143.value0 = base ^ 111565791661942074548873917975502 := by
    rw [boundary15]
    exact Cryptopals.SchoofPsi11XSquareStage142.ladder denote base mulMeaning baseMeaning h14
  exact Cryptopals.SchoofPsi11XSquareStage143.ladder denote base mulMeaning baseMeaning h15
end Cryptopals.SchoofPsi11XSquareBlock8
