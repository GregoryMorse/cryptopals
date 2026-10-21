import SchoofPsi11YConjugateStage16
import SchoofPsi11YConjugateStage17
import SchoofPsi11YConjugateStage18
import SchoofPsi11YConjugateStage19
import SchoofPsi11YConjugateStage20
import SchoofPsi11YConjugateStage21
import SchoofPsi11YConjugateStage22
import SchoofPsi11YConjugateStage23
import SchoofPsi11YConjugateStage24
import SchoofPsi11YConjugateStage25
import SchoofPsi11YConjugateStage26
import SchoofPsi11YConjugateStage27
import SchoofPsi11YConjugateStage28
import SchoofPsi11YConjugateStage29
import SchoofPsi11YConjugateStage30
import SchoofPsi11YConjugateStage31

namespace Cryptopals.SchoofPsi11YConjugateBlock1
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem ladder
    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)
    (mulMeaning : ∀ left right,
      denote (Cryptopals.SchoofPsi11FastProof.mulMod left right) =
        denote left * denote right)
    (baseMeaning : denote [122851204875914214231828428448300814619, 35905118729294680898936705210402151288, 97429323998081893737948218031389465725, 34624777586133429168725109577983826444, 218284099270890810427169217489992751161, 109588666620544883243207001823860279311, 114130784867396904673212948819052133394, 120749866800576663088834140430824208244, 148005726845182024685027277871497504505, 30832339655327871018370916461255732438, 61083311474125075022222536293155928711, 181046777200485381317259182998217458059, 201472002529408032146657326787810876257, 26074370468495033906563459221538960080, 29244192182023092560360519432480966140, 45206852834971142706492749625202160011, 11165090901180337633279519843821695345, 79902947408689802451234083275601113185, 79332500301778194266750563304228883606, 159776924959570109437712642428466234032, 122265717153537811726869380263543877431, 76746463864195044410103758257524240299, 91285459707129597259105546724175550391, 138954419950988024573891433874764028674, 19103788936618031556494206457716227685, 125811006780054998964346968780105065336, 4889591536424977353891348988900922743, 219328475002882890883549566954120301792, 182238340027704211458592359805507397831, 58000492675574280622027874935909428856, 21586615163054807591159444014820642487, 207117739555922436669144551351200512042, 105446747466735807824201027489673022238, 222719174468356100828829115836088893152, 11174184466473964825399292645787213405, 153636627219638695527095153042240619909, 89322671174407029242848624977507079761, 41124176177188201715472983246919531023, 199285988941298300228380494211499110594, 158279015787509547317116417598220929812, 204914075334216026255185538145840236201, 220966498204023517706012015811588264586, 130553152717233828446408313099496118134, 215768547349208971832998616832452324855, 211751892228547683844443091601068781194, 51307006591484104109471436582384719327, 28237511579230812835240355279420519538, 176098311143094420226090050931981001278, 173962152637979967806143712606891839384, 160288588198785931542705323290627667385, 127012181249775381565240713654416388817, 178538794645948122645218585870906757384, 144823012441591220402644254688087280451, 112829332776025795995793111428841432872, 127950796916457869164342795572377079233, 216653607499040118776870937845341239084, 28986666241405827014332011723697023832, 38309774714886352179862323022566075377, 165956874600542602414480149977608766638, 111565672730819488150064576642529351495] = base)
    (start : denote Cryptopals.SchoofPsi11YConjugateStage16.value0 = base ^ 11265) :
    denote Cryptopals.SchoofPsi11YConjugateStage31.value1 =
      base ^ 92285058 := by
  have h0 := start
  have boundary1 : Cryptopals.SchoofPsi11YConjugateStage17.value0 = Cryptopals.SchoofPsi11YConjugateStage16.value1 := by decide
  have h1 : denote Cryptopals.SchoofPsi11YConjugateStage17.value0 = base ^ 22530 := by
    rw [boundary1]
    exact Cryptopals.SchoofPsi11YConjugateStage16.ladder denote base mulMeaning baseMeaning h0
  have boundary2 : Cryptopals.SchoofPsi11YConjugateStage18.value0 = Cryptopals.SchoofPsi11YConjugateStage17.value1 := by decide
  have h2 : denote Cryptopals.SchoofPsi11YConjugateStage18.value0 = base ^ 45060 := by
    rw [boundary2]
    exact Cryptopals.SchoofPsi11YConjugateStage17.ladder denote base mulMeaning baseMeaning h1
  have boundary3 : Cryptopals.SchoofPsi11YConjugateStage19.value0 = Cryptopals.SchoofPsi11YConjugateStage18.value1 := by decide
  have h3 : denote Cryptopals.SchoofPsi11YConjugateStage19.value0 = base ^ 45061 := by
    rw [boundary3]
    exact Cryptopals.SchoofPsi11YConjugateStage18.ladder denote base mulMeaning baseMeaning h2
  have boundary4 : Cryptopals.SchoofPsi11YConjugateStage20.value0 = Cryptopals.SchoofPsi11YConjugateStage19.value1 := by decide
  have h4 : denote Cryptopals.SchoofPsi11YConjugateStage20.value0 = base ^ 90122 := by
    rw [boundary4]
    exact Cryptopals.SchoofPsi11YConjugateStage19.ladder denote base mulMeaning baseMeaning h3
  have boundary5 : Cryptopals.SchoofPsi11YConjugateStage21.value0 = Cryptopals.SchoofPsi11YConjugateStage20.value1 := by decide
  have h5 : denote Cryptopals.SchoofPsi11YConjugateStage21.value0 = base ^ 180244 := by
    rw [boundary5]
    exact Cryptopals.SchoofPsi11YConjugateStage20.ladder denote base mulMeaning baseMeaning h4
  have boundary6 : Cryptopals.SchoofPsi11YConjugateStage22.value0 = Cryptopals.SchoofPsi11YConjugateStage21.value1 := by decide
  have h6 : denote Cryptopals.SchoofPsi11YConjugateStage22.value0 = base ^ 360488 := by
    rw [boundary6]
    exact Cryptopals.SchoofPsi11YConjugateStage21.ladder denote base mulMeaning baseMeaning h5
  have boundary7 : Cryptopals.SchoofPsi11YConjugateStage23.value0 = Cryptopals.SchoofPsi11YConjugateStage22.value1 := by decide
  have h7 : denote Cryptopals.SchoofPsi11YConjugateStage23.value0 = base ^ 720976 := by
    rw [boundary7]
    exact Cryptopals.SchoofPsi11YConjugateStage22.ladder denote base mulMeaning baseMeaning h6
  have boundary8 : Cryptopals.SchoofPsi11YConjugateStage24.value0 = Cryptopals.SchoofPsi11YConjugateStage23.value1 := by decide
  have h8 : denote Cryptopals.SchoofPsi11YConjugateStage24.value0 = base ^ 720977 := by
    rw [boundary8]
    exact Cryptopals.SchoofPsi11YConjugateStage23.ladder denote base mulMeaning baseMeaning h7
  have boundary9 : Cryptopals.SchoofPsi11YConjugateStage25.value0 = Cryptopals.SchoofPsi11YConjugateStage24.value1 := by decide
  have h9 : denote Cryptopals.SchoofPsi11YConjugateStage25.value0 = base ^ 1441954 := by
    rw [boundary9]
    exact Cryptopals.SchoofPsi11YConjugateStage24.ladder denote base mulMeaning baseMeaning h8
  have boundary10 : Cryptopals.SchoofPsi11YConjugateStage26.value0 = Cryptopals.SchoofPsi11YConjugateStage25.value1 := by decide
  have h10 : denote Cryptopals.SchoofPsi11YConjugateStage26.value0 = base ^ 2883908 := by
    rw [boundary10]
    exact Cryptopals.SchoofPsi11YConjugateStage25.ladder denote base mulMeaning baseMeaning h9
  have boundary11 : Cryptopals.SchoofPsi11YConjugateStage27.value0 = Cryptopals.SchoofPsi11YConjugateStage26.value1 := by decide
  have h11 : denote Cryptopals.SchoofPsi11YConjugateStage27.value0 = base ^ 5767816 := by
    rw [boundary11]
    exact Cryptopals.SchoofPsi11YConjugateStage26.ladder denote base mulMeaning baseMeaning h10
  have boundary12 : Cryptopals.SchoofPsi11YConjugateStage28.value0 = Cryptopals.SchoofPsi11YConjugateStage27.value1 := by decide
  have h12 : denote Cryptopals.SchoofPsi11YConjugateStage28.value0 = base ^ 11535632 := by
    rw [boundary12]
    exact Cryptopals.SchoofPsi11YConjugateStage27.ladder denote base mulMeaning baseMeaning h11
  have boundary13 : Cryptopals.SchoofPsi11YConjugateStage29.value0 = Cryptopals.SchoofPsi11YConjugateStage28.value1 := by decide
  have h13 : denote Cryptopals.SchoofPsi11YConjugateStage29.value0 = base ^ 23071264 := by
    rw [boundary13]
    exact Cryptopals.SchoofPsi11YConjugateStage28.ladder denote base mulMeaning baseMeaning h12
  have boundary14 : Cryptopals.SchoofPsi11YConjugateStage30.value0 = Cryptopals.SchoofPsi11YConjugateStage29.value1 := by decide
  have h14 : denote Cryptopals.SchoofPsi11YConjugateStage30.value0 = base ^ 46142528 := by
    rw [boundary14]
    exact Cryptopals.SchoofPsi11YConjugateStage29.ladder denote base mulMeaning baseMeaning h13
  have boundary15 : Cryptopals.SchoofPsi11YConjugateStage31.value0 = Cryptopals.SchoofPsi11YConjugateStage30.value1 := by decide
  have h15 : denote Cryptopals.SchoofPsi11YConjugateStage31.value0 = base ^ 46142529 := by
    rw [boundary15]
    exact Cryptopals.SchoofPsi11YConjugateStage30.ladder denote base mulMeaning baseMeaning h14
  exact Cryptopals.SchoofPsi11YConjugateStage31.ladder denote base mulMeaning baseMeaning h15
end Cryptopals.SchoofPsi11YConjugateBlock1
