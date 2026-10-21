import SchoofPsi11YConjugateStage128
import SchoofPsi11YConjugateStage129
import SchoofPsi11YConjugateStage130
import SchoofPsi11YConjugateStage131
import SchoofPsi11YConjugateStage132
import SchoofPsi11YConjugateStage133
import SchoofPsi11YConjugateStage134
import SchoofPsi11YConjugateStage135
import SchoofPsi11YConjugateStage136
import SchoofPsi11YConjugateStage137
import SchoofPsi11YConjugateStage138
import SchoofPsi11YConjugateStage139
import SchoofPsi11YConjugateStage140
import SchoofPsi11YConjugateStage141
import SchoofPsi11YConjugateStage142
import SchoofPsi11YConjugateStage143

namespace Cryptopals.SchoofPsi11YConjugateBlock8
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem ladder
    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)
    (mulMeaning : ∀ left right,
      denote (Cryptopals.SchoofPsi11FastProof.mulMod left right) =
        denote left * denote right)
    (baseMeaning : denote [122851204875914214231828428448300814619, 35905118729294680898936705210402151288, 97429323998081893737948218031389465725, 34624777586133429168725109577983826444, 218284099270890810427169217489992751161, 109588666620544883243207001823860279311, 114130784867396904673212948819052133394, 120749866800576663088834140430824208244, 148005726845182024685027277871497504505, 30832339655327871018370916461255732438, 61083311474125075022222536293155928711, 181046777200485381317259182998217458059, 201472002529408032146657326787810876257, 26074370468495033906563459221538960080, 29244192182023092560360519432480966140, 45206852834971142706492749625202160011, 11165090901180337633279519843821695345, 79902947408689802451234083275601113185, 79332500301778194266750563304228883606, 159776924959570109437712642428466234032, 122265717153537811726869380263543877431, 76746463864195044410103758257524240299, 91285459707129597259105546724175550391, 138954419950988024573891433874764028674, 19103788936618031556494206457716227685, 125811006780054998964346968780105065336, 4889591536424977353891348988900922743, 219328475002882890883549566954120301792, 182238340027704211458592359805507397831, 58000492675574280622027874935909428856, 21586615163054807591159444014820642487, 207117739555922436669144551351200512042, 105446747466735807824201027489673022238, 222719174468356100828829115836088893152, 11174184466473964825399292645787213405, 153636627219638695527095153042240619909, 89322671174407029242848624977507079761, 41124176177188201715472983246919531023, 199285988941298300228380494211499110594, 158279015787509547317116417598220929812, 204914075334216026255185538145840236201, 220966498204023517706012015811588264586, 130553152717233828446408313099496118134, 215768547349208971832998616832452324855, 211751892228547683844443091601068781194, 51307006591484104109471436582384719327, 28237511579230812835240355279420519538, 176098311143094420226090050931981001278, 173962152637979967806143712606891839384, 160288588198785931542705323290627667385, 127012181249775381565240713654416388817, 178538794645948122645218585870906757384, 144823012441591220402644254688087280451, 112829332776025795995793111428841432872, 127950796916457869164342795572377079233, 216653607499040118776870937845341239084, 28986666241405827014332011723697023832, 38309774714886352179862323022566075377, 165956874600542602414480149977608766638, 111565672730819488150064576642529351495] = base)
    (start : denote Cryptopals.SchoofPsi11YConjugateStage128.value0 = base ^ 217901936839730614353269371045) :
    denote Cryptopals.SchoofPsi11YConjugateStage143.value1 =
      base ^ 223131583323884149097747835951004 := by
  have h0 := start
  have boundary1 : Cryptopals.SchoofPsi11YConjugateStage129.value0 = Cryptopals.SchoofPsi11YConjugateStage128.value1 := by decide
  have h1 : denote Cryptopals.SchoofPsi11YConjugateStage129.value0 = base ^ 435803873679461228706538742090 := by
    rw [boundary1]
    exact Cryptopals.SchoofPsi11YConjugateStage128.ladder denote base mulMeaning baseMeaning h0
  have boundary2 : Cryptopals.SchoofPsi11YConjugateStage130.value0 = Cryptopals.SchoofPsi11YConjugateStage129.value1 := by decide
  have h2 : denote Cryptopals.SchoofPsi11YConjugateStage130.value0 = base ^ 435803873679461228706538742091 := by
    rw [boundary2]
    exact Cryptopals.SchoofPsi11YConjugateStage129.ladder denote base mulMeaning baseMeaning h1
  have boundary3 : Cryptopals.SchoofPsi11YConjugateStage131.value0 = Cryptopals.SchoofPsi11YConjugateStage130.value1 := by decide
  have h3 : denote Cryptopals.SchoofPsi11YConjugateStage131.value0 = base ^ 871607747358922457413077484182 := by
    rw [boundary3]
    exact Cryptopals.SchoofPsi11YConjugateStage130.ladder denote base mulMeaning baseMeaning h2
  have boundary4 : Cryptopals.SchoofPsi11YConjugateStage132.value0 = Cryptopals.SchoofPsi11YConjugateStage131.value1 := by decide
  have h4 : denote Cryptopals.SchoofPsi11YConjugateStage132.value0 = base ^ 871607747358922457413077484183 := by
    rw [boundary4]
    exact Cryptopals.SchoofPsi11YConjugateStage131.ladder denote base mulMeaning baseMeaning h3
  have boundary5 : Cryptopals.SchoofPsi11YConjugateStage133.value0 = Cryptopals.SchoofPsi11YConjugateStage132.value1 := by decide
  have h5 : denote Cryptopals.SchoofPsi11YConjugateStage133.value0 = base ^ 1743215494717844914826154968366 := by
    rw [boundary5]
    exact Cryptopals.SchoofPsi11YConjugateStage132.ladder denote base mulMeaning baseMeaning h4
  have boundary6 : Cryptopals.SchoofPsi11YConjugateStage134.value0 = Cryptopals.SchoofPsi11YConjugateStage133.value1 := by decide
  have h6 : denote Cryptopals.SchoofPsi11YConjugateStage134.value0 = base ^ 1743215494717844914826154968367 := by
    rw [boundary6]
    exact Cryptopals.SchoofPsi11YConjugateStage133.ladder denote base mulMeaning baseMeaning h5
  have boundary7 : Cryptopals.SchoofPsi11YConjugateStage135.value0 = Cryptopals.SchoofPsi11YConjugateStage134.value1 := by decide
  have h7 : denote Cryptopals.SchoofPsi11YConjugateStage135.value0 = base ^ 3486430989435689829652309936734 := by
    rw [boundary7]
    exact Cryptopals.SchoofPsi11YConjugateStage134.ladder denote base mulMeaning baseMeaning h6
  have boundary8 : Cryptopals.SchoofPsi11YConjugateStage136.value0 = Cryptopals.SchoofPsi11YConjugateStage135.value1 := by decide
  have h8 : denote Cryptopals.SchoofPsi11YConjugateStage136.value0 = base ^ 6972861978871379659304619873468 := by
    rw [boundary8]
    exact Cryptopals.SchoofPsi11YConjugateStage135.ladder denote base mulMeaning baseMeaning h7
  have boundary9 : Cryptopals.SchoofPsi11YConjugateStage137.value0 = Cryptopals.SchoofPsi11YConjugateStage136.value1 := by decide
  have h9 : denote Cryptopals.SchoofPsi11YConjugateStage137.value0 = base ^ 13945723957742759318609239746936 := by
    rw [boundary9]
    exact Cryptopals.SchoofPsi11YConjugateStage136.ladder denote base mulMeaning baseMeaning h8
  have boundary10 : Cryptopals.SchoofPsi11YConjugateStage138.value0 = Cryptopals.SchoofPsi11YConjugateStage137.value1 := by decide
  have h10 : denote Cryptopals.SchoofPsi11YConjugateStage138.value0 = base ^ 13945723957742759318609239746937 := by
    rw [boundary10]
    exact Cryptopals.SchoofPsi11YConjugateStage137.ladder denote base mulMeaning baseMeaning h9
  have boundary11 : Cryptopals.SchoofPsi11YConjugateStage139.value0 = Cryptopals.SchoofPsi11YConjugateStage138.value1 := by decide
  have h11 : denote Cryptopals.SchoofPsi11YConjugateStage139.value0 = base ^ 27891447915485518637218479493874 := by
    rw [boundary11]
    exact Cryptopals.SchoofPsi11YConjugateStage138.ladder denote base mulMeaning baseMeaning h10
  have boundary12 : Cryptopals.SchoofPsi11YConjugateStage140.value0 = Cryptopals.SchoofPsi11YConjugateStage139.value1 := by decide
  have h12 : denote Cryptopals.SchoofPsi11YConjugateStage140.value0 = base ^ 27891447915485518637218479493875 := by
    rw [boundary12]
    exact Cryptopals.SchoofPsi11YConjugateStage139.ladder denote base mulMeaning baseMeaning h11
  have boundary13 : Cryptopals.SchoofPsi11YConjugateStage141.value0 = Cryptopals.SchoofPsi11YConjugateStage140.value1 := by decide
  have h13 : denote Cryptopals.SchoofPsi11YConjugateStage141.value0 = base ^ 55782895830971037274436958987750 := by
    rw [boundary13]
    exact Cryptopals.SchoofPsi11YConjugateStage140.ladder denote base mulMeaning baseMeaning h12
  have boundary14 : Cryptopals.SchoofPsi11YConjugateStage142.value0 = Cryptopals.SchoofPsi11YConjugateStage141.value1 := by decide
  have h14 : denote Cryptopals.SchoofPsi11YConjugateStage142.value0 = base ^ 55782895830971037274436958987751 := by
    rw [boundary14]
    exact Cryptopals.SchoofPsi11YConjugateStage141.ladder denote base mulMeaning baseMeaning h13
  have boundary15 : Cryptopals.SchoofPsi11YConjugateStage143.value0 = Cryptopals.SchoofPsi11YConjugateStage142.value1 := by decide
  have h15 : denote Cryptopals.SchoofPsi11YConjugateStage143.value0 = base ^ 111565791661942074548873917975502 := by
    rw [boundary15]
    exact Cryptopals.SchoofPsi11YConjugateStage142.ladder denote base mulMeaning baseMeaning h14
  exact Cryptopals.SchoofPsi11YConjugateStage143.ladder denote base mulMeaning baseMeaning h15
end Cryptopals.SchoofPsi11YConjugateBlock8
