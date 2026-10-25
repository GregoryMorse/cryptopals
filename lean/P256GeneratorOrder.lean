import P256CurveParameters
import IntegerJacobianScalar
import P256ScalarGroupPrimitives

set_option autoImplicit false
set_option maxRecDepth 8192
set_option maxHeartbeats 0

/-! Thirty-two small exact binary blocks. Each raw equality is computed
by the kernel; abstract group refinement composes the entire generator
period without evaluating large group scalar expressions. -/
namespace Cryptopals.P256GeneratorOrder

open P256CurveParameters
open P256CarryFault (prime)
open JacobianGroupArithmetic

def point00 : IntegerJacobianArithmetic.Point := ⟨0, 1, 0⟩
def point01 : IntegerJacobianArithmetic.Point := ⟨55647818027008626796055971216884472682181850334813393642872611629388296806691, 57751298494449666190091178034286274225913042581032789554276614810575742914077, 44951976231558206646102848443427216089131579083053191311162224053644566097087⟩
def point02 : IntegerJacobianArithmetic.Point := ⟨25471562632124155089682290745267626499022734851395345598489761232496028803578, 62701486346377328761836178893533326460236574714802064784913476197677299142437, 53489924027412332200858668414834095921856291337436969074432180500367236965754⟩
def point03 : IntegerJacobianArithmetic.Point := ⟨53924539946204807934875929705282910232830703259363041715608558821660400273461, 20078723915127433803432064053644019100733828207131383228823086344032611526701, 56840157223956406198494327799862998824845668147937177197669414754984495462175⟩
def point04 : IntegerJacobianArithmetic.Point := ⟨84345023797906009396720090523863060409557727138643858655992444399223318165420, 68099732833447190452823107651898236299636954123394417062571496277418751889511, 3890904813244826789877597728913907295972947819454069007141846131070098629967⟩
def point05 : IntegerJacobianArithmetic.Point := ⟨51455874157383654830329137754952352082552599027246311624852390983261652383145, 75209763864878892582565566731118549389222603966011272341257119937493724816496, 56578527321912092341159198153414968045930839344696060459943435058623966838341⟩
def point06 : IntegerJacobianArithmetic.Point := ⟨14258438827592398130794973298343812171131123793597507073880586063730625668726, 42205713258738829848666917423838695395301349300049204845014542621875728001997, 35914404287881753063160338179274899686278141651770559034202796054123379863590⟩
def point07 : IntegerJacobianArithmetic.Point := ⟨60903250491807081847860570280732104470694672601078221481202846210617548100751, 17111886533381684352986343799454133760779457320409913194055029791969408026860, 19014054784069021680794484825431973214432626579802179378755366455452117771904⟩
def point08 : IntegerJacobianArithmetic.Point := ⟨86263771528568472843886490217852942747875885923134673977357184172083287311878, 60768443677682411682504001560098049905332365084766440746720831276184977832851, 9648519570400092799794999791570094091573923260682400745798589373963277932821⟩
def point09 : IntegerJacobianArithmetic.Point := ⟨19873697143176244282590129651803568231654119642176715188540074562466107074239, 74323406258917807165846368294973738501223455121012464923610517117097092031953, 101323221960033418657042771094562101759345265799431645262144551937985417483814⟩
def point10 : IntegerJacobianArithmetic.Point := ⟨8110933364292186935158159307802549457348782237044787476097382661520036896493, 24666001428068461724562253553526982731382611447549049065930340345199607336661, 104189773441731309546724258687460323471418456695506275457316103461669687345190⟩
def point11 : IntegerJacobianArithmetic.Point := ⟨3716137138317270232683484898494640657659006209735504422033012506457608252264, 47067070839403695226272521464035391040517900116934593674870742774553341642068, 74718535066445554879118986399237152456690803962689294699434627480803697215416⟩
def point12 : IntegerJacobianArithmetic.Point := ⟨96413586825826604824478982837389453884785380241935290076448345511560154329312, 19069142910493552894596133888598953640384132260356127830433290472303080410480, 97414011826413441723065940408429506891286783685813086287193371218619166232044⟩
def point13 : IntegerJacobianArithmetic.Point := ⟨66971410687073793064584206232017325350152820676560046835302615286371225452283, 1702722733867438224146077939899699625581511851834759585798025574759521490970, 50198424016825314832674306128223873407268631970649869753447786454238587128692⟩
def point14 : IntegerJacobianArithmetic.Point := ⟨40500097473506696930400903660339690185559504874877979863286129610123116859232, 32357905399412989329322549646350691192336163744433563325774079711615759686764, 110530611093605854257721452477431777287344900409393958924516651195292041969203⟩
def point15 : IntegerJacobianArithmetic.Point := ⟨70711455114401358521931393612796572053272278928783292861018747400173550049491, 82156283365443343115096365288472486033636811621957342028581005875026295593310, 37676603836305817560831532572721880680482462748076601289076623938730717834759⟩
def point16 : IntegerJacobianArithmetic.Point := ⟨103339624542240680651276621392048883727482325683992433097815583388373932014465, 55929039574175145157104155174538846751175587485259807738881094041674604512698, 80118609935856562161688291176213143221676837718613089970639500335256596206461⟩
def point17 : IntegerJacobianArithmetic.Point := ⟨108697521716530645406625236747282030682812046682482965876543279113116708844530, 72053730137716490293457748374283938053696913202707959948328212431769804798064, 22025847121949368873462312165839457440520213204162498802050861029923284110177⟩
def point18 : IntegerJacobianArithmetic.Point := ⟨114895790944018885748708566730436866151957850159150768463144315912613312834755, 13734821598395104150394682180527854248491662763916284073388549742418830898768, 72441883658097862771178982954207189555657682663830202446298841681935160264121⟩
def point19 : IntegerJacobianArithmetic.Point := ⟨101237756116669677309014900471398913505353765806387837950476232359994717600505, 2520676373747768606737967601142174792089049232334688527861530844818716149899, 20994982107617358125774274742563833046751886896372553390365059672451778536055⟩
def point20 : IntegerJacobianArithmetic.Point := ⟨108288925317602983754239896456692744080906346963929045970989647478977799424437, 19638444659848801971322383821628713213812126577363147638292788960180358735713, 81919748294914630930079753280351623300942746331976856694602145793773778113072⟩
def point21 : IntegerJacobianArithmetic.Point := ⟨61260076297478641449419442414857747219084131717657827803871850079919163385994, 16860395255438723716802204201136663359397343858769934233876020734004847974787, 15177103660655813753854196131373975004927221432231882484574986201749603776897⟩
def point22 : IntegerJacobianArithmetic.Point := ⟨35601782926061080725342127891119738986813650910939665024069342102187363698100, 42437397548850956660638366928111928538403797076083167013164171046131742666720, 70639180708998229231779925815061371833576958046063986965216464638905479230742⟩
def point23 : IntegerJacobianArithmetic.Point := ⟨13998288986477253039451421415373085353055422824151335096289516502887265236049, 93645061242456806432971387533161111342320625317925916769464159858370472279431, 45511869323762762450268232684680568681171983195584702667748058806532770777287⟩
def point24 : IntegerJacobianArithmetic.Point := ⟨72216498357248373595617342608847000072492301172688896747689180819680288815740, 70234413568882346745716667123269930481510578941496790189270509323975897506999, 11923175345935461418803465952284884858045243789624088257357821660947428358899⟩
def point25 : IntegerJacobianArithmetic.Point := ⟨76143388617294132165428691007704164565026324917725171319690040130208551093136, 99633294769149554129839351449287838109473474458309775927249243172753158308454, 2548025068256551483284248606683538312799051379474512315613003652395353256643⟩
def point26 : IntegerJacobianArithmetic.Point := ⟨81005098798387122449099007427327262147278576411244982535900904993402611642897, 109083380728313850782859941475752032983548759457484395717899493440967251493120, 45085848833241726636964441218351475749681336147401889193865424337658599763687⟩
def point27 : IntegerJacobianArithmetic.Point := ⟨61503712069368592083242280728506810795131265902821007985356237529270340819465, 42469160042338405508659050836423907513001718651176831969413905595709258900262, 17627309582300972281390702462532338055456496128824125983090547374198141861258⟩
def point28 : IntegerJacobianArithmetic.Point := ⟨97368493105295914948494552794252027387782896837060217838095376686386524367842, 96011864846664944525627438224528077971586723377219866612533986675008349502217, 99941046209707879547905255637130043890959649889016317473344967328153383218821⟩
def point29 : IntegerJacobianArithmetic.Point := ⟨34777136933162313974816133875446035292018323988535480715105301172439615314769, 103911089337294027008285432114440253087614750214728584306012681717308941594639, 64744081298669577280325213083123834053260910458041209936975805268467149020245⟩
def point30 : IntegerJacobianArithmetic.Point := ⟨108792166327187962099416262845413913871969206396467820563028959430128949664310, 66827973165753439032079455993638137932455173658857852222501935118050323344499, 52431857671128098958158490019148155512649357376272821360905488660442111387226⟩
def point31 : IntegerJacobianArithmetic.Point := ⟨110746595085636056127089264649551309525951490351702887096355071448401013283570, 28733947240406518902633895911400515380418834138267774307944481514982990976449, 23400393601079521078762497599947178653158462538642962338656122205956177670172⟩
def point32 : IntegerJacobianArithmetic.Point := ⟨0, 1, 0⟩

theorem initial_represents : Represents (-3 : Field) (coefficient : Field)
    (JacobianBatchDecode.importPoint prime point00) (0 • generator) := by
  simp [Represents, JacobianBatchDecode.importPoint, point00, SchoofProjective.affine,
    AffinePointArithmetic.encode_zero]

theorem run_generator (count scalar : Nat) (point : IntegerJacobianArithmetic.Point) (coefficientValue : Nat)
    (scalarBound : scalar < 2 ^ count) (valid : IntegerJacobianArithmetic.Canonical prime point)
    (represents : Represents (-3 : Field) (coefficient : Field)
      (JacobianBatchDecode.importPoint prime point) (coefficientValue • generator)) :
    Represents (-3 : Field) (coefficient : Field)
      (JacobianBatchDecode.importPoint prime (IntegerJacobianScalar.run prime (-3)
        (AffineCanonicalCoordinates.pointCoordinates prime generator) count scalar point))
      ((2 ^ count * coefficientValue + scalar) • generator) := by
  have complete := IntegerJacobianScalar.run_group prime (-3) (coefficient : Int)
  rw [Int.cast_neg, Int.cast_ofNat, Int.cast_natCast] at complete
  exact complete generator count scalar point coefficientValue (P256FieldPrimitives.two_nonzero (F := Field))
    scalarBound valid represents

theorem block01 : IntegerJacobianScalar.run prime (-3) (some (generatorX, generatorY)) 8 255 point00 = point01 := by
  apply SchoofProjective.Point.ext <;> decide +kernel

theorem prefix01 : Represents (-3 : Field) (coefficient : Field)
    (JacobianBatchDecode.importPoint prime point01) (255 • generator) := by
  have result := run_generator 8 255
    point00 0 (by decide) (by unfold IntegerJacobianArithmetic.Canonical; decide)
    initial_represents
  rw [generator_coordinates, block01] at result
  have coefficientIdentity : 2 ^ 8 * 0 + 255 = 255 := by decide
  simpa only [coefficientIdentity] using result

theorem block02 : IntegerJacobianScalar.run prime (-3) (some (generatorX, generatorY)) 8 255 point01 = point02 := by
  apply SchoofProjective.Point.ext <;> decide +kernel

theorem prefix02 : Represents (-3 : Field) (coefficient : Field)
    (JacobianBatchDecode.importPoint prime point02) (65535 • generator) := by
  have result := run_generator 8 255
    point01 255 (by decide) (by unfold IntegerJacobianArithmetic.Canonical; decide)
    prefix01
  rw [generator_coordinates, block02] at result
  have coefficientIdentity : 2 ^ 8 * 255 + 255 = 65535 := by decide
  simpa only [coefficientIdentity] using result

theorem block03 : IntegerJacobianScalar.run prime (-3) (some (generatorX, generatorY)) 8 255 point02 = point03 := by
  apply SchoofProjective.Point.ext <;> decide +kernel

theorem prefix03 : Represents (-3 : Field) (coefficient : Field)
    (JacobianBatchDecode.importPoint prime point03) (16777215 • generator) := by
  have result := run_generator 8 255
    point02 65535 (by decide) (by unfold IntegerJacobianArithmetic.Canonical; decide)
    prefix02
  rw [generator_coordinates, block03] at result
  have coefficientIdentity : 2 ^ 8 * 65535 + 255 = 16777215 := by decide
  simpa only [coefficientIdentity] using result

theorem block04 : IntegerJacobianScalar.run prime (-3) (some (generatorX, generatorY)) 8 255 point03 = point04 := by
  apply SchoofProjective.Point.ext <;> decide +kernel

theorem prefix04 : Represents (-3 : Field) (coefficient : Field)
    (JacobianBatchDecode.importPoint prime point04) (4294967295 • generator) := by
  have result := run_generator 8 255
    point03 16777215 (by decide) (by unfold IntegerJacobianArithmetic.Canonical; decide)
    prefix03
  rw [generator_coordinates, block04] at result
  have coefficientIdentity : 2 ^ 8 * 16777215 + 255 = 4294967295 := by decide
  simpa only [coefficientIdentity] using result

theorem block05 : IntegerJacobianScalar.run prime (-3) (some (generatorX, generatorY)) 8 0 point04 = point05 := by
  apply SchoofProjective.Point.ext <;> decide +kernel

theorem prefix05 : Represents (-3 : Field) (coefficient : Field)
    (JacobianBatchDecode.importPoint prime point05) (1099511627520 • generator) := by
  have result := run_generator 8 0
    point04 4294967295 (by decide) (by unfold IntegerJacobianArithmetic.Canonical; decide)
    prefix04
  rw [generator_coordinates, block05] at result
  have coefficientIdentity : 2 ^ 8 * 4294967295 + 0 = 1099511627520 := by decide
  simpa only [coefficientIdentity] using result

theorem block06 : IntegerJacobianScalar.run prime (-3) (some (generatorX, generatorY)) 8 0 point05 = point06 := by
  apply SchoofProjective.Point.ext <;> decide +kernel

theorem prefix06 : Represents (-3 : Field) (coefficient : Field)
    (JacobianBatchDecode.importPoint prime point06) (281474976645120 • generator) := by
  have result := run_generator 8 0
    point05 1099511627520 (by decide) (by unfold IntegerJacobianArithmetic.Canonical; decide)
    prefix05
  rw [generator_coordinates, block06] at result
  have coefficientIdentity : 2 ^ 8 * 1099511627520 + 0 = 281474976645120 := by decide
  simpa only [coefficientIdentity] using result

theorem block07 : IntegerJacobianScalar.run prime (-3) (some (generatorX, generatorY)) 8 0 point06 = point07 := by
  apply SchoofProjective.Point.ext <;> decide +kernel

theorem prefix07 : Represents (-3 : Field) (coefficient : Field)
    (JacobianBatchDecode.importPoint prime point07) (72057594021150720 • generator) := by
  have result := run_generator 8 0
    point06 281474976645120 (by decide) (by unfold IntegerJacobianArithmetic.Canonical; decide)
    prefix06
  rw [generator_coordinates, block07] at result
  have coefficientIdentity : 2 ^ 8 * 281474976645120 + 0 = 72057594021150720 := by decide
  simpa only [coefficientIdentity] using result

theorem block08 : IntegerJacobianScalar.run prime (-3) (some (generatorX, generatorY)) 8 0 point07 = point08 := by
  apply SchoofProjective.Point.ext <;> decide +kernel

theorem prefix08 : Represents (-3 : Field) (coefficient : Field)
    (JacobianBatchDecode.importPoint prime point08) (18446744069414584320 • generator) := by
  have result := run_generator 8 0
    point07 72057594021150720 (by decide) (by unfold IntegerJacobianArithmetic.Canonical; decide)
    prefix07
  rw [generator_coordinates, block08] at result
  have coefficientIdentity : 2 ^ 8 * 72057594021150720 + 0 = 18446744069414584320 := by decide
  simpa only [coefficientIdentity] using result

theorem block09 : IntegerJacobianScalar.run prime (-3) (some (generatorX, generatorY)) 8 255 point08 = point09 := by
  apply SchoofProjective.Point.ext <;> decide +kernel

theorem prefix09 : Represents (-3 : Field) (coefficient : Field)
    (JacobianBatchDecode.importPoint prime point09) (4722366481770133586175 • generator) := by
  have result := run_generator 8 255
    point08 18446744069414584320 (by decide) (by unfold IntegerJacobianArithmetic.Canonical; decide)
    prefix08
  rw [generator_coordinates, block09] at result
  have coefficientIdentity : 2 ^ 8 * 18446744069414584320 + 255 = 4722366481770133586175 := by decide
  simpa only [coefficientIdentity] using result

theorem block10 : IntegerJacobianScalar.run prime (-3) (some (generatorX, generatorY)) 8 255 point09 = point10 := by
  apply SchoofProjective.Point.ext <;> decide +kernel

theorem prefix10 : Represents (-3 : Field) (coefficient : Field)
    (JacobianBatchDecode.importPoint prime point10) (1208925819333154198061055 • generator) := by
  have result := run_generator 8 255
    point09 4722366481770133586175 (by decide) (by unfold IntegerJacobianArithmetic.Canonical; decide)
    prefix09
  rw [generator_coordinates, block10] at result
  have coefficientIdentity : 2 ^ 8 * 4722366481770133586175 + 255 = 1208925819333154198061055 := by decide
  simpa only [coefficientIdentity] using result

theorem block11 : IntegerJacobianScalar.run prime (-3) (some (generatorX, generatorY)) 8 255 point10 = point11 := by
  apply SchoofProjective.Point.ext <;> decide +kernel

theorem prefix11 : Represents (-3 : Field) (coefficient : Field)
    (JacobianBatchDecode.importPoint prime point11) (309485009749287474703630335 • generator) := by
  have result := run_generator 8 255
    point10 1208925819333154198061055 (by decide) (by unfold IntegerJacobianArithmetic.Canonical; decide)
    prefix10
  rw [generator_coordinates, block11] at result
  have coefficientIdentity : 2 ^ 8 * 1208925819333154198061055 + 255 = 309485009749287474703630335 := by decide
  simpa only [coefficientIdentity] using result

theorem block12 : IntegerJacobianScalar.run prime (-3) (some (generatorX, generatorY)) 8 255 point11 = point12 := by
  apply SchoofProjective.Point.ext <;> decide +kernel

theorem prefix12 : Represents (-3 : Field) (coefficient : Field)
    (JacobianBatchDecode.importPoint prime point12) (79228162495817593524129366015 • generator) := by
  have result := run_generator 8 255
    point11 309485009749287474703630335 (by decide) (by unfold IntegerJacobianArithmetic.Canonical; decide)
    prefix11
  rw [generator_coordinates, block12] at result
  have coefficientIdentity : 2 ^ 8 * 309485009749287474703630335 + 255 = 79228162495817593524129366015 := by decide
  simpa only [coefficientIdentity] using result

theorem block13 : IntegerJacobianScalar.run prime (-3) (some (generatorX, generatorY)) 8 255 point12 = point13 := by
  apply SchoofProjective.Point.ext <;> decide +kernel

theorem prefix13 : Represents (-3 : Field) (coefficient : Field)
    (JacobianBatchDecode.importPoint prime point13) (20282409598929303942177117700095 • generator) := by
  have result := run_generator 8 255
    point12 79228162495817593524129366015 (by decide) (by unfold IntegerJacobianArithmetic.Canonical; decide)
    prefix12
  rw [generator_coordinates, block13] at result
  have coefficientIdentity : 2 ^ 8 * 79228162495817593524129366015 + 255 = 20282409598929303942177117700095 := by decide
  simpa only [coefficientIdentity] using result

theorem block14 : IntegerJacobianScalar.run prime (-3) (some (generatorX, generatorY)) 8 255 point13 = point14 := by
  apply SchoofProjective.Point.ext <;> decide +kernel

theorem prefix14 : Represents (-3 : Field) (coefficient : Field)
    (JacobianBatchDecode.importPoint prime point14) (5192296857325901809197342131224575 • generator) := by
  have result := run_generator 8 255
    point13 20282409598929303942177117700095 (by decide) (by unfold IntegerJacobianArithmetic.Canonical; decide)
    prefix13
  rw [generator_coordinates, block14] at result
  have coefficientIdentity : 2 ^ 8 * 20282409598929303942177117700095 + 255 = 5192296857325901809197342131224575 := by decide
  simpa only [coefficientIdentity] using result

theorem block15 : IntegerJacobianScalar.run prime (-3) (some (generatorX, generatorY)) 8 255 point14 = point15 := by
  apply SchoofProjective.Point.ext <;> decide +kernel

theorem prefix15 : Represents (-3 : Field) (coefficient : Field)
    (JacobianBatchDecode.importPoint prime point15) (1329227995475430863154519585593491455 • generator) := by
  have result := run_generator 8 255
    point14 5192296857325901809197342131224575 (by decide) (by unfold IntegerJacobianArithmetic.Canonical; decide)
    prefix14
  rw [generator_coordinates, block15] at result
  have coefficientIdentity : 2 ^ 8 * 5192296857325901809197342131224575 + 255 = 1329227995475430863154519585593491455 := by decide
  simpa only [coefficientIdentity] using result

theorem block16 : IntegerJacobianScalar.run prime (-3) (some (generatorX, generatorY)) 8 255 point15 = point16 := by
  apply SchoofProjective.Point.ext <;> decide +kernel

theorem prefix16 : Represents (-3 : Field) (coefficient : Field)
    (JacobianBatchDecode.importPoint prime point16) (340282366841710300967557013911933812735 • generator) := by
  have result := run_generator 8 255
    point15 1329227995475430863154519585593491455 (by decide) (by unfold IntegerJacobianArithmetic.Canonical; decide)
    prefix15
  rw [generator_coordinates, block16] at result
  have coefficientIdentity : 2 ^ 8 * 1329227995475430863154519585593491455 + 255 = 340282366841710300967557013911933812735 := by decide
  simpa only [coefficientIdentity] using result

theorem block17 : IntegerJacobianScalar.run prime (-3) (some (generatorX, generatorY)) 8 188 point16 = point17 := by
  apply SchoofProjective.Point.ext <;> decide +kernel

theorem prefix17 : Represents (-3 : Field) (coefficient : Field)
    (JacobianBatchDecode.importPoint prime point17) (87112285911477837047694595561455056060348 • generator) := by
  have result := run_generator 8 188
    point16 340282366841710300967557013911933812735 (by decide) (by unfold IntegerJacobianArithmetic.Canonical; decide)
    prefix16
  rw [generator_coordinates, block17] at result
  have coefficientIdentity : 2 ^ 8 * 340282366841710300967557013911933812735 + 188 = 87112285911477837047694595561455056060348 := by decide
  simpa only [coefficientIdentity] using result

theorem block18 : IntegerJacobianScalar.run prime (-3) (some (generatorX, generatorY)) 8 230 point17 = point18 := by
  apply SchoofProjective.Point.ext <;> decide +kernel

theorem prefix18 : Represents (-3 : Field) (coefficient : Field)
    (JacobianBatchDecode.importPoint prime point18) (22300745193338326284209816463732494351449318 • generator) := by
  have result := run_generator 8 230
    point17 87112285911477837047694595561455056060348 (by decide) (by unfold IntegerJacobianArithmetic.Canonical; decide)
    prefix17
  rw [generator_coordinates, block18] at result
  have coefficientIdentity : 2 ^ 8 * 87112285911477837047694595561455056060348 + 230 = 22300745193338326284209816463732494351449318 := by decide
  simpa only [coefficientIdentity] using result

theorem block19 : IntegerJacobianScalar.run prime (-3) (some (generatorX, generatorY)) 8 250 point18 = point19 := by
  apply SchoofProjective.Point.ext <;> decide +kernel

theorem prefix19 : Represents (-3 : Field) (coefficient : Field)
    (JacobianBatchDecode.importPoint prime point19) (5708990769494611528757713014715518553971025658 • generator) := by
  have result := run_generator 8 250
    point18 22300745193338326284209816463732494351449318 (by decide) (by unfold IntegerJacobianArithmetic.Canonical; decide)
    prefix18
  rw [generator_coordinates, block19] at result
  have coefficientIdentity : 2 ^ 8 * 22300745193338326284209816463732494351449318 + 250 = 5708990769494611528757713014715518553971025658 := by decide
  simpa only [coefficientIdentity] using result

theorem block20 : IntegerJacobianScalar.run prime (-3) (some (generatorX, generatorY)) 8 173 point19 = point20 := by
  apply SchoofProjective.Point.ext <;> decide +kernel

theorem prefix20 : Represents (-3 : Field) (coefficient : Field)
    (JacobianBatchDecode.importPoint prime point20) (1461501636990620551361974531767172749816582568621 • generator) := by
  have result := run_generator 8 173
    point19 5708990769494611528757713014715518553971025658 (by decide) (by unfold IntegerJacobianArithmetic.Canonical; decide)
    prefix19
  rw [generator_coordinates, block20] at result
  have coefficientIdentity : 2 ^ 8 * 5708990769494611528757713014715518553971025658 + 173 = 1461501636990620551361974531767172749816582568621 := by decide
  simpa only [coefficientIdentity] using result

theorem block21 : IntegerJacobianScalar.run prime (-3) (some (generatorX, generatorY)) 8 167 point20 = point21 := by
  apply SchoofProjective.Point.ext <;> decide +kernel

theorem prefix21 : Represents (-3 : Field) (coefficient : Field)
    (JacobianBatchDecode.importPoint prime point21) (374144419069598861148665480132396223953045137567143 • generator) := by
  have result := run_generator 8 167
    point20 1461501636990620551361974531767172749816582568621 (by decide) (by unfold IntegerJacobianArithmetic.Canonical; decide)
    prefix20
  rw [generator_coordinates, block21] at result
  have coefficientIdentity : 2 ^ 8 * 1461501636990620551361974531767172749816582568621 + 167 = 374144419069598861148665480132396223953045137567143 := by decide
  simpa only [coefficientIdentity] using result

theorem block22 : IntegerJacobianScalar.run prime (-3) (some (generatorX, generatorY)) 8 23 point21 = point22 := by
  apply SchoofProjective.Point.ext <;> decide +kernel

theorem prefix22 : Represents (-3 : Field) (coefficient : Field)
    (JacobianBatchDecode.importPoint prime point22) (95780971281817308454058362913893433331979555217188631 • generator) := by
  have result := run_generator 8 23
    point21 374144419069598861148665480132396223953045137567143 (by decide) (by unfold IntegerJacobianArithmetic.Canonical; decide)
    prefix21
  rw [generator_coordinates, block22] at result
  have coefficientIdentity : 2 ^ 8 * 374144419069598861148665480132396223953045137567143 + 23 = 95780971281817308454058362913893433331979555217188631 := by decide
  simpa only [coefficientIdentity] using result

theorem block23 : IntegerJacobianScalar.run prime (-3) (some (generatorX, generatorY)) 8 158 point22 = point23 := by
  apply SchoofProjective.Point.ext <;> decide +kernel

theorem prefix23 : Represents (-3 : Field) (coefficient : Field)
    (JacobianBatchDecode.importPoint prime point23) (24519928648145230964238940905956718932986766135600289694 • generator) := by
  have result := run_generator 8 158
    point22 95780971281817308454058362913893433331979555217188631 (by decide) (by unfold IntegerJacobianArithmetic.Canonical; decide)
    prefix22
  rw [generator_coordinates, block23] at result
  have coefficientIdentity : 2 ^ 8 * 95780971281817308454058362913893433331979555217188631 + 158 = 24519928648145230964238940905956718932986766135600289694 := by decide
  simpa only [coefficientIdentity] using result

theorem block24 : IntegerJacobianScalar.run prime (-3) (some (generatorX, generatorY)) 8 132 point23 = point24 := by
  apply SchoofProjective.Point.ext <;> decide +kernel

theorem prefix24 : Represents (-3 : Field) (coefficient : Field)
    (JacobianBatchDecode.importPoint prime point24) (6277101733925179126845168871924920046844612130713674161796 • generator) := by
  have result := run_generator 8 132
    point23 24519928648145230964238940905956718932986766135600289694 (by decide) (by unfold IntegerJacobianArithmetic.Canonical; decide)
    prefix23
  rw [generator_coordinates, block24] at result
  have coefficientIdentity : 2 ^ 8 * 24519928648145230964238940905956718932986766135600289694 + 132 = 6277101733925179126845168871924920046844612130713674161796 := by decide
  simpa only [coefficientIdentity] using result

theorem block25 : IntegerJacobianScalar.run prime (-3) (some (generatorX, generatorY)) 8 243 point24 = point25 := by
  apply SchoofProjective.Point.ext <;> decide +kernel

theorem prefix25 : Represents (-3 : Field) (coefficient : Field)
    (JacobianBatchDecode.importPoint prime point25) (1606938043884845856472363231212779531992220705462700585420019 • generator) := by
  have result := run_generator 8 243
    point24 6277101733925179126845168871924920046844612130713674161796 (by decide) (by unfold IntegerJacobianArithmetic.Canonical; decide)
    prefix24
  rw [generator_coordinates, block25] at result
  have coefficientIdentity : 2 ^ 8 * 6277101733925179126845168871924920046844612130713674161796 + 243 = 1606938043884845856472363231212779531992220705462700585420019 := by decide
  simpa only [coefficientIdentity] using result

theorem block26 : IntegerJacobianScalar.run prime (-3) (some (generatorX, generatorY)) 8 185 point25 = point26 := by
  apply SchoofProjective.Point.ext <;> decide +kernel

theorem prefix26 : Represents (-3 : Field) (coefficient : Field)
    (JacobianBatchDecode.importPoint prime point26) (411376139234520539256924987190471560190008500598451349867525049 • generator) := by
  have result := run_generator 8 185
    point25 1606938043884845856472363231212779531992220705462700585420019 (by decide) (by unfold IntegerJacobianArithmetic.Canonical; decide)
    prefix25
  rw [generator_coordinates, block26] at result
  have coefficientIdentity : 2 ^ 8 * 1606938043884845856472363231212779531992220705462700585420019 + 185 = 411376139234520539256924987190471560190008500598451349867525049 := by decide
  simpa only [coefficientIdentity] using result

theorem block27 : IntegerJacobianScalar.run prime (-3) (some (generatorX, generatorY)) 8 202 point26 = point27 := by
  apply SchoofProjective.Point.ext <;> decide +kernel

theorem prefix27 : Represents (-3 : Field) (coefficient : Field)
    (JacobianBatchDecode.importPoint prime point27) (105312291644037258049772796720760719408642176153203545566086412746 • generator) := by
  have result := run_generator 8 202
    point26 411376139234520539256924987190471560190008500598451349867525049 (by decide) (by unfold IntegerJacobianArithmetic.Canonical; decide)
    prefix26
  rw [generator_coordinates, block27] at result
  have coefficientIdentity : 2 ^ 8 * 411376139234520539256924987190471560190008500598451349867525049 + 202 = 105312291644037258049772796720760719408642176153203545566086412746 := by decide
  simpa only [coefficientIdentity] using result

theorem block28 : IntegerJacobianScalar.run prime (-3) (some (generatorX, generatorY)) 8 194 point27 = point28 := by
  apply SchoofProjective.Point.ext <;> decide +kernel

theorem prefix28 : Represents (-3 : Field) (coefficient : Field)
    (JacobianBatchDecode.importPoint prime point28) (26959946660873538060741835960514744168612397095220107664918121663170 • generator) := by
  have result := run_generator 8 194
    point27 105312291644037258049772796720760719408642176153203545566086412746 (by decide) (by unfold IntegerJacobianArithmetic.Canonical; decide)
    prefix27
  rw [generator_coordinates, block28] at result
  have coefficientIdentity : 2 ^ 8 * 105312291644037258049772796720760719408642176153203545566086412746 + 194 = 26959946660873538060741835960514744168612397095220107664918121663170 := by decide
  simpa only [coefficientIdentity] using result

theorem block29 : IntegerJacobianScalar.run prime (-3) (some (generatorX, generatorY)) 8 252 point28 = point29 := by
  apply SchoofProjective.Point.ext <;> decide +kernel

theorem prefix29 : Represents (-3 : Field) (coefficient : Field)
    (JacobianBatchDecode.importPoint prime point29) (6901746345183625743549910005891774507164773656376347562219039145771772 • generator) := by
  have result := run_generator 8 252
    point28 26959946660873538060741835960514744168612397095220107664918121663170 (by decide) (by unfold IntegerJacobianArithmetic.Canonical; decide)
    prefix28
  rw [generator_coordinates, block29] at result
  have coefficientIdentity : 2 ^ 8 * 26959946660873538060741835960514744168612397095220107664918121663170 + 252 = 6901746345183625743549910005891774507164773656376347562219039145771772 := by decide
  simpa only [coefficientIdentity] using result

theorem block30 : IntegerJacobianScalar.run prime (-3) (some (generatorX, generatorY)) 8 99 point29 = point30 := by
  apply SchoofProjective.Point.ext <;> decide +kernel

theorem prefix30 : Represents (-3 : Field) (coefficient : Field)
    (JacobianBatchDecode.importPoint prime point30) (1766847064367008190348776961508294273834182056032344975928074021317573731 • generator) := by
  have result := run_generator 8 99
    point29 6901746345183625743549910005891774507164773656376347562219039145771772 (by decide) (by unfold IntegerJacobianArithmetic.Canonical; decide)
    prefix29
  rw [generator_coordinates, block30] at result
  have coefficientIdentity : 2 ^ 8 * 6901746345183625743549910005891774507164773656376347562219039145771772 + 99 = 1766847064367008190348776961508294273834182056032344975928074021317573731 := by decide
  simpa only [coefficientIdentity] using result

theorem block31 : IntegerJacobianScalar.run prime (-3) (some (generatorX, generatorY)) 8 37 point30 = point31 := by
  apply SchoofProjective.Point.ext <;> decide +kernel

theorem prefix31 : Represents (-3 : Field) (coefficient : Field)
    (JacobianBatchDecode.importPoint prime point31) (452312848477954096729286902146123334101550606344280313837586949457298875173 • generator) := by
  have result := run_generator 8 37
    point30 1766847064367008190348776961508294273834182056032344975928074021317573731 (by decide) (by unfold IntegerJacobianArithmetic.Canonical; decide)
    prefix30
  rw [generator_coordinates, block31] at result
  have coefficientIdentity : 2 ^ 8 * 1766847064367008190348776961508294273834182056032344975928074021317573731 + 37 = 452312848477954096729286902146123334101550606344280313837586949457298875173 := by decide
  simpa only [coefficientIdentity] using result

theorem block32 : IntegerJacobianScalar.run prime (-3) (some (generatorX, generatorY)) 8 81 point31 = point32 := by
  apply SchoofProjective.Point.ext <;> decide +kernel

theorem prefix32 : Represents (-3 : Field) (coefficient : Field)
    (JacobianBatchDecode.importPoint prime point32) (115792089210356248762697446949407573529996955224135760342422259061068512044369 • generator) := by
  have result := run_generator 8 81
    point31 452312848477954096729286902146123334101550606344280313837586949457298875173 (by decide) (by unfold IntegerJacobianArithmetic.Canonical; decide)
    prefix31
  rw [generator_coordinates, block32] at result
  have coefficientIdentity : 2 ^ 8 * 452312848477954096729286902146123334101550606344280313837586949457298875173 + 81 = 115792089210356248762697446949407573529996955224135760342422259061068512044369 := by decide
  simpa only [coefficientIdentity] using result

theorem generator_period : order • generator = 0 := by
  have represented := prefix32
  apply (JacobianRepresentedDomain.infinity_iff_zero (-3) (coefficient : Field)
    (JacobianBatchDecode.importPoint prime point32) (order • generator) represented).1
  rfl

end Cryptopals.P256GeneratorOrder
