import SchoofPsi13YConjugateStage112
import SchoofPsi13YConjugateStage113
import SchoofPsi13YConjugateStage114
import SchoofPsi13YConjugateStage115
import SchoofPsi13YConjugateStage116
import SchoofPsi13YConjugateStage117
import SchoofPsi13YConjugateStage118
import SchoofPsi13YConjugateStage119
import SchoofPsi13YConjugateStage120
import SchoofPsi13YConjugateStage121
import SchoofPsi13YConjugateStage122
import SchoofPsi13YConjugateStage123
import SchoofPsi13YConjugateStage124
import SchoofPsi13YConjugateStage125
import SchoofPsi13YConjugateStage126
import SchoofPsi13YConjugateStage127

namespace Cryptopals.SchoofPsi13YConjugateBlock7
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem ladder
    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)
    (mulMeaning : ∀ left right,
      denote (Cryptopals.SchoofPsi13FastProof.mulMod left right) =
        denote left * denote right)
    (baseMeaning : denote [224875667435665322979591031121278997555, 224109708565357018984188697215228552322, 154260978719658674233084462442057325885, 227286598268666267754664309710666758267, 75667690903790434931695817843493202349, 233442064326514472928235535268890326315, 20482804517142782698658390251141951197, 108360513565908171950828871968913293203, 6206284907661988306058886574015241184, 161149168954363628121713402470776200514, 145380617355746663965537447009059762151, 109808001531011883925529309772686099110, 78099692880697091294779485451469747152, 186729947937734805271013569176501559368, 113487156300218003946914811070719680211, 227626430556169503321569667837621506003, 220109574327888891322696304701838393972, 23452906770245338799583272886159690576, 177576254052481698879152423369501312283, 168229516271428331055705627674074421148, 122747509767631838432733347836335268892, 42585921088283890426227585951932840564, 121332897722804840465270717910430470562, 97117518587127176908646087012588366183, 126534927086373571566667874267965403958, 218956915796393559987726982374691319545, 54118274426916202310385639036389829135, 44119031255176647578000278476199840122, 162338060965547565304269424462731212710, 77379135779427258519125436847298426918, 90392842482726830705929253604800988474, 31640368013412646115366319154234095084, 8764123790797913420828042426820664208, 114011431864821832973471452115405331542, 24406277740484648450155295638915048101, 1349629252173248375186059506334181385, 174748856700692819332318069537103789118, 77004031340556695676670551191717456993, 218032789243622625967234062202930719954, 28227513284456981193066339242438564145, 94409811514621343123011329259959776626, 141038081516611746942229792653650994074, 72355242791318839344398228402126859974, 220965075441607692551548789402100662458, 105091065455860598658246312568525976045, 139987375818192733016402438813732587170, 26609244902516202225297080747389693596, 21561428123424011952419019516142126891, 209410341664086092327960871143128807421, 219878171983361276936064706124344275653, 52546427317951615737785895701165854672, 83159488343972637701724007186072176199, 156786714000091567005210746573190859391, 171350798776456564697828492545496796526, 55706404202112655240491601528050090999, 183801917130422028177897582052728501392, 55073101921001933594526247483332019887, 155351384475353781611270612659857253002, 218419600191180962693090653874833125336, 61052070236277880648101373856996504573, 60681777888548302107747063574400633814, 143719045776959992590219424187535768151, 231144977854348287096172920065236949662, 120464865423419863493526157923482758697, 152940254502618853035684822241394948732, 172283251180894440119379282231998342314, 98486698680049994588465105844267357201, 188198508372874259247206417866038851997, 13357589758225908597807714478974933487, 97500089079874788728421315407546431518, 109576520309816078740262625160560672844, 206569690519642020973300508957558718692, 206182991209770729388135549026231842251, 192220077416416441000177489360141484846, 118569526746209034011062659303710931641, 87356285466312156339220219766540050386, 178439355185726959183486408879682993356, 15820102156542631954105976970972898964, 190163135071661952271929044816914141879, 10886619058218303500916452655397826933, 16642073820160813281600696673761198543, 41706267012833795425595962326055370618, 182861396372960319554915875794150670995, 15371227559012881594009906212971548990] = base)
    (start : denote Cryptopals.SchoofPsi13YConjugateStage112.value0 = base ^ 53198715048762357019841155) :
    denote Cryptopals.SchoofPsi13YConjugateStage127.value1 =
      base ^ 217901936839730614353269371045 := by
  have h0 := start
  have boundary1 : Cryptopals.SchoofPsi13YConjugateStage113.value0 = Cryptopals.SchoofPsi13YConjugateStage112.value1 := by decide
  have h1 : denote Cryptopals.SchoofPsi13YConjugateStage113.value0 = base ^ 106397430097524714039682310 := by
    rw [boundary1]
    exact Cryptopals.SchoofPsi13YConjugateStage112.ladder denote base mulMeaning baseMeaning h0
  have boundary2 : Cryptopals.SchoofPsi13YConjugateStage114.value0 = Cryptopals.SchoofPsi13YConjugateStage113.value1 := by decide
  have h2 : denote Cryptopals.SchoofPsi13YConjugateStage114.value0 = base ^ 212794860195049428079364620 := by
    rw [boundary2]
    exact Cryptopals.SchoofPsi13YConjugateStage113.ladder denote base mulMeaning baseMeaning h1
  have boundary3 : Cryptopals.SchoofPsi13YConjugateStage115.value0 = Cryptopals.SchoofPsi13YConjugateStage114.value1 := by decide
  have h3 : denote Cryptopals.SchoofPsi13YConjugateStage115.value0 = base ^ 425589720390098856158729240 := by
    rw [boundary3]
    exact Cryptopals.SchoofPsi13YConjugateStage114.ladder denote base mulMeaning baseMeaning h2
  have boundary4 : Cryptopals.SchoofPsi13YConjugateStage116.value0 = Cryptopals.SchoofPsi13YConjugateStage115.value1 := by decide
  have h4 : denote Cryptopals.SchoofPsi13YConjugateStage116.value0 = base ^ 851179440780197712317458480 := by
    rw [boundary4]
    exact Cryptopals.SchoofPsi13YConjugateStage115.ladder denote base mulMeaning baseMeaning h3
  have boundary5 : Cryptopals.SchoofPsi13YConjugateStage117.value0 = Cryptopals.SchoofPsi13YConjugateStage116.value1 := by decide
  have h5 : denote Cryptopals.SchoofPsi13YConjugateStage117.value0 = base ^ 1702358881560395424634916960 := by
    rw [boundary5]
    exact Cryptopals.SchoofPsi13YConjugateStage116.ladder denote base mulMeaning baseMeaning h4
  have boundary6 : Cryptopals.SchoofPsi13YConjugateStage118.value0 = Cryptopals.SchoofPsi13YConjugateStage117.value1 := by decide
  have h6 : denote Cryptopals.SchoofPsi13YConjugateStage118.value0 = base ^ 1702358881560395424634916961 := by
    rw [boundary6]
    exact Cryptopals.SchoofPsi13YConjugateStage117.ladder denote base mulMeaning baseMeaning h5
  have boundary7 : Cryptopals.SchoofPsi13YConjugateStage119.value0 = Cryptopals.SchoofPsi13YConjugateStage118.value1 := by decide
  have h7 : denote Cryptopals.SchoofPsi13YConjugateStage119.value0 = base ^ 3404717763120790849269833922 := by
    rw [boundary7]
    exact Cryptopals.SchoofPsi13YConjugateStage118.ladder denote base mulMeaning baseMeaning h6
  have boundary8 : Cryptopals.SchoofPsi13YConjugateStage120.value0 = Cryptopals.SchoofPsi13YConjugateStage119.value1 := by decide
  have h8 : denote Cryptopals.SchoofPsi13YConjugateStage120.value0 = base ^ 6809435526241581698539667844 := by
    rw [boundary8]
    exact Cryptopals.SchoofPsi13YConjugateStage119.ladder denote base mulMeaning baseMeaning h7
  have boundary9 : Cryptopals.SchoofPsi13YConjugateStage121.value0 = Cryptopals.SchoofPsi13YConjugateStage120.value1 := by decide
  have h9 : denote Cryptopals.SchoofPsi13YConjugateStage121.value0 = base ^ 6809435526241581698539667845 := by
    rw [boundary9]
    exact Cryptopals.SchoofPsi13YConjugateStage120.ladder denote base mulMeaning baseMeaning h8
  have boundary10 : Cryptopals.SchoofPsi13YConjugateStage122.value0 = Cryptopals.SchoofPsi13YConjugateStage121.value1 := by decide
  have h10 : denote Cryptopals.SchoofPsi13YConjugateStage122.value0 = base ^ 13618871052483163397079335690 := by
    rw [boundary10]
    exact Cryptopals.SchoofPsi13YConjugateStage121.ladder denote base mulMeaning baseMeaning h9
  have boundary11 : Cryptopals.SchoofPsi13YConjugateStage123.value0 = Cryptopals.SchoofPsi13YConjugateStage122.value1 := by decide
  have h11 : denote Cryptopals.SchoofPsi13YConjugateStage123.value0 = base ^ 27237742104966326794158671380 := by
    rw [boundary11]
    exact Cryptopals.SchoofPsi13YConjugateStage122.ladder denote base mulMeaning baseMeaning h10
  have boundary12 : Cryptopals.SchoofPsi13YConjugateStage124.value0 = Cryptopals.SchoofPsi13YConjugateStage123.value1 := by decide
  have h12 : denote Cryptopals.SchoofPsi13YConjugateStage124.value0 = base ^ 54475484209932653588317342760 := by
    rw [boundary12]
    exact Cryptopals.SchoofPsi13YConjugateStage123.ladder denote base mulMeaning baseMeaning h11
  have boundary13 : Cryptopals.SchoofPsi13YConjugateStage125.value0 = Cryptopals.SchoofPsi13YConjugateStage124.value1 := by decide
  have h13 : denote Cryptopals.SchoofPsi13YConjugateStage125.value0 = base ^ 54475484209932653588317342761 := by
    rw [boundary13]
    exact Cryptopals.SchoofPsi13YConjugateStage124.ladder denote base mulMeaning baseMeaning h12
  have boundary14 : Cryptopals.SchoofPsi13YConjugateStage126.value0 = Cryptopals.SchoofPsi13YConjugateStage125.value1 := by decide
  have h14 : denote Cryptopals.SchoofPsi13YConjugateStage126.value0 = base ^ 108950968419865307176634685522 := by
    rw [boundary14]
    exact Cryptopals.SchoofPsi13YConjugateStage125.ladder denote base mulMeaning baseMeaning h13
  have boundary15 : Cryptopals.SchoofPsi13YConjugateStage127.value0 = Cryptopals.SchoofPsi13YConjugateStage126.value1 := by decide
  have h15 : denote Cryptopals.SchoofPsi13YConjugateStage127.value0 = base ^ 217901936839730614353269371044 := by
    rw [boundary15]
    exact Cryptopals.SchoofPsi13YConjugateStage126.ladder denote base mulMeaning baseMeaning h14
  exact Cryptopals.SchoofPsi13YConjugateStage127.ladder denote base mulMeaning baseMeaning h15
end Cryptopals.SchoofPsi13YConjugateBlock7
