import SchoofPsi11YConjugateStage160
import SchoofPsi11YConjugateStage161
import SchoofPsi11YConjugateStage162
import SchoofPsi11YConjugateStage163
import SchoofPsi11YConjugateStage164
import SchoofPsi11YConjugateStage165
import SchoofPsi11YConjugateStage166
import SchoofPsi11YConjugateStage167
import SchoofPsi11YConjugateStage168
import SchoofPsi11YConjugateStage169
import SchoofPsi11YConjugateStage170
import SchoofPsi11YConjugateStage171
import SchoofPsi11YConjugateStage172
import SchoofPsi11YConjugateStage173
import SchoofPsi11YConjugateStage174
import SchoofPsi11YConjugateStage175

namespace Cryptopals.SchoofPsi11YConjugateBlock10
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem ladder
    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)
    (mulMeaning : ∀ left right,
      denote (Cryptopals.SchoofPsi11FastProof.mulMod left right) =
        denote left * denote right)
    (baseMeaning : denote [122851204875914214231828428448300814619, 35905118729294680898936705210402151288, 97429323998081893737948218031389465725, 34624777586133429168725109577983826444, 218284099270890810427169217489992751161, 109588666620544883243207001823860279311, 114130784867396904673212948819052133394, 120749866800576663088834140430824208244, 148005726845182024685027277871497504505, 30832339655327871018370916461255732438, 61083311474125075022222536293155928711, 181046777200485381317259182998217458059, 201472002529408032146657326787810876257, 26074370468495033906563459221538960080, 29244192182023092560360519432480966140, 45206852834971142706492749625202160011, 11165090901180337633279519843821695345, 79902947408689802451234083275601113185, 79332500301778194266750563304228883606, 159776924959570109437712642428466234032, 122265717153537811726869380263543877431, 76746463864195044410103758257524240299, 91285459707129597259105546724175550391, 138954419950988024573891433874764028674, 19103788936618031556494206457716227685, 125811006780054998964346968780105065336, 4889591536424977353891348988900922743, 219328475002882890883549566954120301792, 182238340027704211458592359805507397831, 58000492675574280622027874935909428856, 21586615163054807591159444014820642487, 207117739555922436669144551351200512042, 105446747466735807824201027489673022238, 222719174468356100828829115836088893152, 11174184466473964825399292645787213405, 153636627219638695527095153042240619909, 89322671174407029242848624977507079761, 41124176177188201715472983246919531023, 199285988941298300228380494211499110594, 158279015787509547317116417598220929812, 204914075334216026255185538145840236201, 220966498204023517706012015811588264586, 130553152717233828446408313099496118134, 215768547349208971832998616832452324855, 211751892228547683844443091601068781194, 51307006591484104109471436582384719327, 28237511579230812835240355279420519538, 176098311143094420226090050931981001278, 173962152637979967806143712606891839384, 160288588198785931542705323290627667385, 127012181249775381565240713654416388817, 178538794645948122645218585870906757384, 144823012441591220402644254688087280451, 112829332776025795995793111428841432872, 127950796916457869164342795572377079233, 216653607499040118776870937845341239084, 28986666241405827014332011723697023832, 38309774714886352179862323022566075377, 165956874600542602414480149977608766638, 111565672730819488150064576642529351495] = base)
    (start : denote Cryptopals.SchoofPsi11YConjugateStage160.value0 = base ^ 114243370661828684338046892006915046) :
    denote Cryptopals.SchoofPsi11YConjugateStage175.value1 =
      base ^ 116985211557712572762160017415081008966 := by
  have h0 := start
  have boundary1 : Cryptopals.SchoofPsi11YConjugateStage161.value0 = Cryptopals.SchoofPsi11YConjugateStage160.value1 := by decide
  have h1 : denote Cryptopals.SchoofPsi11YConjugateStage161.value0 = base ^ 114243370661828684338046892006915047 := by
    rw [boundary1]
    exact Cryptopals.SchoofPsi11YConjugateStage160.ladder denote base mulMeaning baseMeaning h0
  have boundary2 : Cryptopals.SchoofPsi11YConjugateStage162.value0 = Cryptopals.SchoofPsi11YConjugateStage161.value1 := by decide
  have h2 : denote Cryptopals.SchoofPsi11YConjugateStage162.value0 = base ^ 228486741323657368676093784013830094 := by
    rw [boundary2]
    exact Cryptopals.SchoofPsi11YConjugateStage161.ladder denote base mulMeaning baseMeaning h1
  have boundary3 : Cryptopals.SchoofPsi11YConjugateStage163.value0 = Cryptopals.SchoofPsi11YConjugateStage162.value1 := by decide
  have h3 : denote Cryptopals.SchoofPsi11YConjugateStage163.value0 = base ^ 228486741323657368676093784013830095 := by
    rw [boundary3]
    exact Cryptopals.SchoofPsi11YConjugateStage162.ladder denote base mulMeaning baseMeaning h2
  have boundary4 : Cryptopals.SchoofPsi11YConjugateStage164.value0 = Cryptopals.SchoofPsi11YConjugateStage163.value1 := by decide
  have h4 : denote Cryptopals.SchoofPsi11YConjugateStage164.value0 = base ^ 456973482647314737352187568027660190 := by
    rw [boundary4]
    exact Cryptopals.SchoofPsi11YConjugateStage163.ladder denote base mulMeaning baseMeaning h3
  have boundary5 : Cryptopals.SchoofPsi11YConjugateStage165.value0 = Cryptopals.SchoofPsi11YConjugateStage164.value1 := by decide
  have h5 : denote Cryptopals.SchoofPsi11YConjugateStage165.value0 = base ^ 456973482647314737352187568027660191 := by
    rw [boundary5]
    exact Cryptopals.SchoofPsi11YConjugateStage164.ladder denote base mulMeaning baseMeaning h4
  have boundary6 : Cryptopals.SchoofPsi11YConjugateStage166.value0 = Cryptopals.SchoofPsi11YConjugateStage165.value1 := by decide
  have h6 : denote Cryptopals.SchoofPsi11YConjugateStage166.value0 = base ^ 913946965294629474704375136055320382 := by
    rw [boundary6]
    exact Cryptopals.SchoofPsi11YConjugateStage165.ladder denote base mulMeaning baseMeaning h5
  have boundary7 : Cryptopals.SchoofPsi11YConjugateStage167.value0 = Cryptopals.SchoofPsi11YConjugateStage166.value1 := by decide
  have h7 : denote Cryptopals.SchoofPsi11YConjugateStage167.value0 = base ^ 1827893930589258949408750272110640764 := by
    rw [boundary7]
    exact Cryptopals.SchoofPsi11YConjugateStage166.ladder denote base mulMeaning baseMeaning h6
  have boundary8 : Cryptopals.SchoofPsi11YConjugateStage168.value0 = Cryptopals.SchoofPsi11YConjugateStage167.value1 := by decide
  have h8 : denote Cryptopals.SchoofPsi11YConjugateStage168.value0 = base ^ 1827893930589258949408750272110640765 := by
    rw [boundary8]
    exact Cryptopals.SchoofPsi11YConjugateStage167.ladder denote base mulMeaning baseMeaning h7
  have boundary9 : Cryptopals.SchoofPsi11YConjugateStage169.value0 = Cryptopals.SchoofPsi11YConjugateStage168.value1 := by decide
  have h9 : denote Cryptopals.SchoofPsi11YConjugateStage169.value0 = base ^ 3655787861178517898817500544221281530 := by
    rw [boundary9]
    exact Cryptopals.SchoofPsi11YConjugateStage168.ladder denote base mulMeaning baseMeaning h8
  have boundary10 : Cryptopals.SchoofPsi11YConjugateStage170.value0 = Cryptopals.SchoofPsi11YConjugateStage169.value1 := by decide
  have h10 : denote Cryptopals.SchoofPsi11YConjugateStage170.value0 = base ^ 7311575722357035797635001088442563060 := by
    rw [boundary10]
    exact Cryptopals.SchoofPsi11YConjugateStage169.ladder denote base mulMeaning baseMeaning h9
  have boundary11 : Cryptopals.SchoofPsi11YConjugateStage171.value0 = Cryptopals.SchoofPsi11YConjugateStage170.value1 := by decide
  have h11 : denote Cryptopals.SchoofPsi11YConjugateStage171.value0 = base ^ 14623151444714071595270002176885126120 := by
    rw [boundary11]
    exact Cryptopals.SchoofPsi11YConjugateStage170.ladder denote base mulMeaning baseMeaning h10
  have boundary12 : Cryptopals.SchoofPsi11YConjugateStage172.value0 = Cryptopals.SchoofPsi11YConjugateStage171.value1 := by decide
  have h12 : denote Cryptopals.SchoofPsi11YConjugateStage172.value0 = base ^ 29246302889428143190540004353770252240 := by
    rw [boundary12]
    exact Cryptopals.SchoofPsi11YConjugateStage171.ladder denote base mulMeaning baseMeaning h11
  have boundary13 : Cryptopals.SchoofPsi11YConjugateStage173.value0 = Cryptopals.SchoofPsi11YConjugateStage172.value1 := by decide
  have h13 : denote Cryptopals.SchoofPsi11YConjugateStage173.value0 = base ^ 29246302889428143190540004353770252241 := by
    rw [boundary13]
    exact Cryptopals.SchoofPsi11YConjugateStage172.ladder denote base mulMeaning baseMeaning h12
  have boundary14 : Cryptopals.SchoofPsi11YConjugateStage174.value0 = Cryptopals.SchoofPsi11YConjugateStage173.value1 := by decide
  have h14 : denote Cryptopals.SchoofPsi11YConjugateStage174.value0 = base ^ 58492605778856286381080008707540504482 := by
    rw [boundary14]
    exact Cryptopals.SchoofPsi11YConjugateStage173.ladder denote base mulMeaning baseMeaning h13
  have boundary15 : Cryptopals.SchoofPsi11YConjugateStage175.value0 = Cryptopals.SchoofPsi11YConjugateStage174.value1 := by decide
  have h15 : denote Cryptopals.SchoofPsi11YConjugateStage175.value0 = base ^ 58492605778856286381080008707540504483 := by
    rw [boundary15]
    exact Cryptopals.SchoofPsi11YConjugateStage174.ladder denote base mulMeaning baseMeaning h14
  exact Cryptopals.SchoofPsi11YConjugateStage175.ladder denote base mulMeaning baseMeaning h15
end Cryptopals.SchoofPsi11YConjugateBlock10
