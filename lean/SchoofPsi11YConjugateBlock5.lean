import SchoofPsi11YConjugateStage80
import SchoofPsi11YConjugateStage81
import SchoofPsi11YConjugateStage82
import SchoofPsi11YConjugateStage83
import SchoofPsi11YConjugateStage84
import SchoofPsi11YConjugateStage85
import SchoofPsi11YConjugateStage86
import SchoofPsi11YConjugateStage87
import SchoofPsi11YConjugateStage88
import SchoofPsi11YConjugateStage89
import SchoofPsi11YConjugateStage90
import SchoofPsi11YConjugateStage91
import SchoofPsi11YConjugateStage92
import SchoofPsi11YConjugateStage93
import SchoofPsi11YConjugateStage94
import SchoofPsi11YConjugateStage95

namespace Cryptopals.SchoofPsi11YConjugateBlock5
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem ladder
    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)
    (mulMeaning : ∀ left right,
      denote (Cryptopals.SchoofPsi11FastProof.mulMod left right) =
        denote left * denote right)
    (baseMeaning : denote [122851204875914214231828428448300814619, 35905118729294680898936705210402151288, 97429323998081893737948218031389465725, 34624777586133429168725109577983826444, 218284099270890810427169217489992751161, 109588666620544883243207001823860279311, 114130784867396904673212948819052133394, 120749866800576663088834140430824208244, 148005726845182024685027277871497504505, 30832339655327871018370916461255732438, 61083311474125075022222536293155928711, 181046777200485381317259182998217458059, 201472002529408032146657326787810876257, 26074370468495033906563459221538960080, 29244192182023092560360519432480966140, 45206852834971142706492749625202160011, 11165090901180337633279519843821695345, 79902947408689802451234083275601113185, 79332500301778194266750563304228883606, 159776924959570109437712642428466234032, 122265717153537811726869380263543877431, 76746463864195044410103758257524240299, 91285459707129597259105546724175550391, 138954419950988024573891433874764028674, 19103788936618031556494206457716227685, 125811006780054998964346968780105065336, 4889591536424977353891348988900922743, 219328475002882890883549566954120301792, 182238340027704211458592359805507397831, 58000492675574280622027874935909428856, 21586615163054807591159444014820642487, 207117739555922436669144551351200512042, 105446747466735807824201027489673022238, 222719174468356100828829115836088893152, 11174184466473964825399292645787213405, 153636627219638695527095153042240619909, 89322671174407029242848624977507079761, 41124176177188201715472983246919531023, 199285988941298300228380494211499110594, 158279015787509547317116417598220929812, 204914075334216026255185538145840236201, 220966498204023517706012015811588264586, 130553152717233828446408313099496118134, 215768547349208971832998616832452324855, 211751892228547683844443091601068781194, 51307006591484104109471436582384719327, 28237511579230812835240355279420519538, 176098311143094420226090050931981001278, 173962152637979967806143712606891839384, 160288588198785931542705323290627667385, 127012181249775381565240713654416388817, 178538794645948122645218585870906757384, 144823012441591220402644254688087280451, 112829332776025795995793111428841432872, 127950796916457869164342795572377079233, 216653607499040118776870937845341239084, 28986666241405827014332011723697023832, 38309774714886352179862323022566075377, 165956874600542602414480149977608766638, 111565672730819488150064576642529351495] = base)
    (start : denote Cryptopals.SchoofPsi11YConjugateStage80.value0 = base ^ 3170890512988707840) :
    denote Cryptopals.SchoofPsi11YConjugateStage95.value1 =
      base ^ 12987967541201747319297 := by
  have h0 := start
  have boundary1 : Cryptopals.SchoofPsi11YConjugateStage81.value0 = Cryptopals.SchoofPsi11YConjugateStage80.value1 := by decide
  have h1 : denote Cryptopals.SchoofPsi11YConjugateStage81.value0 = base ^ 3170890512988707841 := by
    rw [boundary1]
    exact Cryptopals.SchoofPsi11YConjugateStage80.ladder denote base mulMeaning baseMeaning h0
  have boundary2 : Cryptopals.SchoofPsi11YConjugateStage82.value0 = Cryptopals.SchoofPsi11YConjugateStage81.value1 := by decide
  have h2 : denote Cryptopals.SchoofPsi11YConjugateStage82.value0 = base ^ 6341781025977415682 := by
    rw [boundary2]
    exact Cryptopals.SchoofPsi11YConjugateStage81.ladder denote base mulMeaning baseMeaning h1
  have boundary3 : Cryptopals.SchoofPsi11YConjugateStage83.value0 = Cryptopals.SchoofPsi11YConjugateStage82.value1 := by decide
  have h3 : denote Cryptopals.SchoofPsi11YConjugateStage83.value0 = base ^ 6341781025977415683 := by
    rw [boundary3]
    exact Cryptopals.SchoofPsi11YConjugateStage82.ladder denote base mulMeaning baseMeaning h2
  have boundary4 : Cryptopals.SchoofPsi11YConjugateStage84.value0 = Cryptopals.SchoofPsi11YConjugateStage83.value1 := by decide
  have h4 : denote Cryptopals.SchoofPsi11YConjugateStage84.value0 = base ^ 12683562051954831366 := by
    rw [boundary4]
    exact Cryptopals.SchoofPsi11YConjugateStage83.ladder denote base mulMeaning baseMeaning h3
  have boundary5 : Cryptopals.SchoofPsi11YConjugateStage85.value0 = Cryptopals.SchoofPsi11YConjugateStage84.value1 := by decide
  have h5 : denote Cryptopals.SchoofPsi11YConjugateStage85.value0 = base ^ 25367124103909662732 := by
    rw [boundary5]
    exact Cryptopals.SchoofPsi11YConjugateStage84.ladder denote base mulMeaning baseMeaning h4
  have boundary6 : Cryptopals.SchoofPsi11YConjugateStage86.value0 = Cryptopals.SchoofPsi11YConjugateStage85.value1 := by decide
  have h6 : denote Cryptopals.SchoofPsi11YConjugateStage86.value0 = base ^ 25367124103909662733 := by
    rw [boundary6]
    exact Cryptopals.SchoofPsi11YConjugateStage85.ladder denote base mulMeaning baseMeaning h5
  have boundary7 : Cryptopals.SchoofPsi11YConjugateStage87.value0 = Cryptopals.SchoofPsi11YConjugateStage86.value1 := by decide
  have h7 : denote Cryptopals.SchoofPsi11YConjugateStage87.value0 = base ^ 50734248207819325466 := by
    rw [boundary7]
    exact Cryptopals.SchoofPsi11YConjugateStage86.ladder denote base mulMeaning baseMeaning h6
  have boundary8 : Cryptopals.SchoofPsi11YConjugateStage88.value0 = Cryptopals.SchoofPsi11YConjugateStage87.value1 := by decide
  have h8 : denote Cryptopals.SchoofPsi11YConjugateStage88.value0 = base ^ 101468496415638650932 := by
    rw [boundary8]
    exact Cryptopals.SchoofPsi11YConjugateStage87.ladder denote base mulMeaning baseMeaning h7
  have boundary9 : Cryptopals.SchoofPsi11YConjugateStage89.value0 = Cryptopals.SchoofPsi11YConjugateStage88.value1 := by decide
  have h9 : denote Cryptopals.SchoofPsi11YConjugateStage89.value0 = base ^ 202936992831277301864 := by
    rw [boundary9]
    exact Cryptopals.SchoofPsi11YConjugateStage88.ladder denote base mulMeaning baseMeaning h8
  have boundary10 : Cryptopals.SchoofPsi11YConjugateStage90.value0 = Cryptopals.SchoofPsi11YConjugateStage89.value1 := by decide
  have h10 : denote Cryptopals.SchoofPsi11YConjugateStage90.value0 = base ^ 405873985662554603728 := by
    rw [boundary10]
    exact Cryptopals.SchoofPsi11YConjugateStage89.ladder denote base mulMeaning baseMeaning h9
  have boundary11 : Cryptopals.SchoofPsi11YConjugateStage91.value0 = Cryptopals.SchoofPsi11YConjugateStage90.value1 := by decide
  have h11 : denote Cryptopals.SchoofPsi11YConjugateStage91.value0 = base ^ 811747971325109207456 := by
    rw [boundary11]
    exact Cryptopals.SchoofPsi11YConjugateStage90.ladder denote base mulMeaning baseMeaning h10
  have boundary12 : Cryptopals.SchoofPsi11YConjugateStage92.value0 = Cryptopals.SchoofPsi11YConjugateStage91.value1 := by decide
  have h12 : denote Cryptopals.SchoofPsi11YConjugateStage92.value0 = base ^ 1623495942650218414912 := by
    rw [boundary12]
    exact Cryptopals.SchoofPsi11YConjugateStage91.ladder denote base mulMeaning baseMeaning h11
  have boundary13 : Cryptopals.SchoofPsi11YConjugateStage93.value0 = Cryptopals.SchoofPsi11YConjugateStage92.value1 := by decide
  have h13 : denote Cryptopals.SchoofPsi11YConjugateStage93.value0 = base ^ 3246991885300436829824 := by
    rw [boundary13]
    exact Cryptopals.SchoofPsi11YConjugateStage92.ladder denote base mulMeaning baseMeaning h12
  have boundary14 : Cryptopals.SchoofPsi11YConjugateStage94.value0 = Cryptopals.SchoofPsi11YConjugateStage93.value1 := by decide
  have h14 : denote Cryptopals.SchoofPsi11YConjugateStage94.value0 = base ^ 6493983770600873659648 := by
    rw [boundary14]
    exact Cryptopals.SchoofPsi11YConjugateStage93.ladder denote base mulMeaning baseMeaning h13
  have boundary15 : Cryptopals.SchoofPsi11YConjugateStage95.value0 = Cryptopals.SchoofPsi11YConjugateStage94.value1 := by decide
  have h15 : denote Cryptopals.SchoofPsi11YConjugateStage95.value0 = base ^ 12987967541201747319296 := by
    rw [boundary15]
    exact Cryptopals.SchoofPsi11YConjugateStage94.ladder denote base mulMeaning baseMeaning h14
  exact Cryptopals.SchoofPsi11YConjugateStage95.ladder denote base mulMeaning baseMeaning h15
end Cryptopals.SchoofPsi11YConjugateBlock5
