import TwistTrialContinuation60

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 65536
set_option maxHeartbeats 0

namespace Cryptopals.TwistTrialCertificates60
open CurveTrialBlocks59 TwistTrialContinuation60

def state0 : State := ⟨2,233970423115425145549737651362517029924,[],false⟩

def state1 : State := ⟨1025,252265743928064063705947810361149,[2,11,107,197],false⟩
theorem block0 : steps 16777215 512 state0 = state1 := by
  decide +kernel

def state2 : State := ⟨2049,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block1 : steps 16777215 512 state1 = state2 := by
  decide +kernel

def state3 : State := ⟨3073,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block2 : steps 16777215 512 state2 = state3 := by
  decide +kernel

def state4 : State := ⟨4097,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block3 : steps 16777215 512 state3 = state4 := by
  decide +kernel

def state5 : State := ⟨5121,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block4 : steps 16777215 512 state4 = state5 := by
  decide +kernel

def state6 : State := ⟨6145,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block5 : steps 16777215 512 state5 = state6 := by
  decide +kernel

def state7 : State := ⟨7169,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block6 : steps 16777215 512 state6 = state7 := by
  decide +kernel

def state8 : State := ⟨8193,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block7 : steps 16777215 512 state7 = state8 := by
  decide +kernel

def state9 : State := ⟨9217,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block8 : steps 16777215 512 state8 = state9 := by
  decide +kernel

def state10 : State := ⟨10241,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block9 : steps 16777215 512 state9 = state10 := by
  decide +kernel

def state11 : State := ⟨11265,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block10 : steps 16777215 512 state10 = state11 := by
  decide +kernel

def state12 : State := ⟨12289,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block11 : steps 16777215 512 state11 = state12 := by
  decide +kernel

def state13 : State := ⟨13313,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block12 : steps 16777215 512 state12 = state13 := by
  decide +kernel

def state14 : State := ⟨14337,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block13 : steps 16777215 512 state13 = state14 := by
  decide +kernel

def state15 : State := ⟨15361,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block14 : steps 16777215 512 state14 = state15 := by
  decide +kernel

def state16 : State := ⟨16385,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block15 : steps 16777215 512 state15 = state16 := by
  decide +kernel

def state17 : State := ⟨17409,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block16 : steps 16777215 512 state16 = state17 := by
  decide +kernel

def state18 : State := ⟨18433,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block17 : steps 16777215 512 state17 = state18 := by
  decide +kernel

def state19 : State := ⟨19457,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block18 : steps 16777215 512 state18 = state19 := by
  decide +kernel

def state20 : State := ⟨20481,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block19 : steps 16777215 512 state19 = state20 := by
  decide +kernel

def state21 : State := ⟨21505,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block20 : steps 16777215 512 state20 = state21 := by
  decide +kernel

def state22 : State := ⟨22529,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block21 : steps 16777215 512 state21 = state22 := by
  decide +kernel

def state23 : State := ⟨23553,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block22 : steps 16777215 512 state22 = state23 := by
  decide +kernel

def state24 : State := ⟨24577,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block23 : steps 16777215 512 state23 = state24 := by
  decide +kernel

def state25 : State := ⟨25601,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block24 : steps 16777215 512 state24 = state25 := by
  decide +kernel

def state26 : State := ⟨26625,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block25 : steps 16777215 512 state25 = state26 := by
  decide +kernel

def state27 : State := ⟨27649,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block26 : steps 16777215 512 state26 = state27 := by
  decide +kernel

def state28 : State := ⟨28673,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block27 : steps 16777215 512 state27 = state28 := by
  decide +kernel

def state29 : State := ⟨29697,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block28 : steps 16777215 512 state28 = state29 := by
  decide +kernel

def state30 : State := ⟨30721,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block29 : steps 16777215 512 state29 = state30 := by
  decide +kernel

def state31 : State := ⟨31745,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block30 : steps 16777215 512 state30 = state31 := by
  decide +kernel

def state32 : State := ⟨32769,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block31 : steps 16777215 512 state31 = state32 := by
  decide +kernel

def state33 : State := ⟨33793,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block32 : steps 16777215 512 state32 = state33 := by
  decide +kernel

def state34 : State := ⟨34817,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block33 : steps 16777215 512 state33 = state34 := by
  decide +kernel

def state35 : State := ⟨35841,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block34 : steps 16777215 512 state34 = state35 := by
  decide +kernel

def state36 : State := ⟨36865,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block35 : steps 16777215 512 state35 = state36 := by
  decide +kernel

def state37 : State := ⟨37889,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block36 : steps 16777215 512 state36 = state37 := by
  decide +kernel

def state38 : State := ⟨38913,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block37 : steps 16777215 512 state37 = state38 := by
  decide +kernel

def state39 : State := ⟨39937,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block38 : steps 16777215 512 state38 = state39 := by
  decide +kernel

def state40 : State := ⟨40961,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block39 : steps 16777215 512 state39 = state40 := by
  decide +kernel

def state41 : State := ⟨41985,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block40 : steps 16777215 512 state40 = state41 := by
  decide +kernel

def state42 : State := ⟨43009,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block41 : steps 16777215 512 state41 = state42 := by
  decide +kernel

def state43 : State := ⟨44033,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block42 : steps 16777215 512 state42 = state43 := by
  decide +kernel

def state44 : State := ⟨45057,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block43 : steps 16777215 512 state43 = state44 := by
  decide +kernel

def state45 : State := ⟨46081,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block44 : steps 16777215 512 state44 = state45 := by
  decide +kernel

def state46 : State := ⟨47105,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block45 : steps 16777215 512 state45 = state46 := by
  decide +kernel

def state47 : State := ⟨48129,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block46 : steps 16777215 512 state46 = state47 := by
  decide +kernel

def state48 : State := ⟨49153,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block47 : steps 16777215 512 state47 = state48 := by
  decide +kernel

def state49 : State := ⟨50177,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block48 : steps 16777215 512 state48 = state49 := by
  decide +kernel

def state50 : State := ⟨51201,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block49 : steps 16777215 512 state49 = state50 := by
  decide +kernel

def state51 : State := ⟨52225,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block50 : steps 16777215 512 state50 = state51 := by
  decide +kernel

def state52 : State := ⟨53249,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block51 : steps 16777215 512 state51 = state52 := by
  decide +kernel

def state53 : State := ⟨54273,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block52 : steps 16777215 512 state52 = state53 := by
  decide +kernel

def state54 : State := ⟨55297,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block53 : steps 16777215 512 state53 = state54 := by
  decide +kernel

def state55 : State := ⟨56321,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block54 : steps 16777215 512 state54 = state55 := by
  decide +kernel

def state56 : State := ⟨57345,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block55 : steps 16777215 512 state55 = state56 := by
  decide +kernel

def state57 : State := ⟨58369,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block56 : steps 16777215 512 state56 = state57 := by
  decide +kernel

def state58 : State := ⟨59393,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block57 : steps 16777215 512 state57 = state58 := by
  decide +kernel

def state59 : State := ⟨60417,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block58 : steps 16777215 512 state58 = state59 := by
  decide +kernel

def state60 : State := ⟨61441,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block59 : steps 16777215 512 state59 = state60 := by
  decide +kernel

def state61 : State := ⟨62465,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block60 : steps 16777215 512 state60 = state61 := by
  decide +kernel

def state62 : State := ⟨63489,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block61 : steps 16777215 512 state61 = state62 := by
  decide +kernel

def state63 : State := ⟨64513,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block62 : steps 16777215 512 state62 = state63 := by
  decide +kernel

def state64 : State := ⟨65537,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block63 : steps 16777215 512 state63 = state64 := by
  decide +kernel

def state65 : State := ⟨66561,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block64 : steps 16777215 512 state64 = state65 := by
  decide +kernel

def state66 : State := ⟨67585,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block65 : steps 16777215 512 state65 = state66 := by
  decide +kernel

def state67 : State := ⟨68609,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block66 : steps 16777215 512 state66 = state67 := by
  decide +kernel

def state68 : State := ⟨69633,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block67 : steps 16777215 512 state67 = state68 := by
  decide +kernel

def state69 : State := ⟨70657,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block68 : steps 16777215 512 state68 = state69 := by
  decide +kernel

def state70 : State := ⟨71681,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block69 : steps 16777215 512 state69 = state70 := by
  decide +kernel

def state71 : State := ⟨72705,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block70 : steps 16777215 512 state70 = state71 := by
  decide +kernel

def state72 : State := ⟨73729,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block71 : steps 16777215 512 state71 = state72 := by
  decide +kernel

def state73 : State := ⟨74753,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block72 : steps 16777215 512 state72 = state73 := by
  decide +kernel

def state74 : State := ⟨75777,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block73 : steps 16777215 512 state73 = state74 := by
  decide +kernel

def state75 : State := ⟨76801,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block74 : steps 16777215 512 state74 = state75 := by
  decide +kernel

def state76 : State := ⟨77825,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block75 : steps 16777215 512 state75 = state76 := by
  decide +kernel

def state77 : State := ⟨78849,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block76 : steps 16777215 512 state76 = state77 := by
  decide +kernel

def state78 : State := ⟨79873,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block77 : steps 16777215 512 state77 = state78 := by
  decide +kernel

def state79 : State := ⟨80897,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block78 : steps 16777215 512 state78 = state79 := by
  decide +kernel

def state80 : State := ⟨81921,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block79 : steps 16777215 512 state79 = state80 := by
  decide +kernel

def state81 : State := ⟨82945,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block80 : steps 16777215 512 state80 = state81 := by
  decide +kernel

def state82 : State := ⟨83969,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block81 : steps 16777215 512 state81 = state82 := by
  decide +kernel

def state83 : State := ⟨84993,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block82 : steps 16777215 512 state82 = state83 := by
  decide +kernel

def state84 : State := ⟨86017,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block83 : steps 16777215 512 state83 = state84 := by
  decide +kernel

def state85 : State := ⟨87041,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block84 : steps 16777215 512 state84 = state85 := by
  decide +kernel

def state86 : State := ⟨88065,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block85 : steps 16777215 512 state85 = state86 := by
  decide +kernel

def state87 : State := ⟨89089,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block86 : steps 16777215 512 state86 = state87 := by
  decide +kernel

def state88 : State := ⟨90113,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block87 : steps 16777215 512 state87 = state88 := by
  decide +kernel

def state89 : State := ⟨91137,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block88 : steps 16777215 512 state88 = state89 := by
  decide +kernel

def state90 : State := ⟨92161,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block89 : steps 16777215 512 state89 = state90 := by
  decide +kernel

def state91 : State := ⟨93185,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block90 : steps 16777215 512 state90 = state91 := by
  decide +kernel

def state92 : State := ⟨94209,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block91 : steps 16777215 512 state91 = state92 := by
  decide +kernel

def state93 : State := ⟨95233,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block92 : steps 16777215 512 state92 = state93 := by
  decide +kernel

def state94 : State := ⟨96257,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block93 : steps 16777215 512 state93 = state94 := by
  decide +kernel

def state95 : State := ⟨97281,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block94 : steps 16777215 512 state94 = state95 := by
  decide +kernel

def state96 : State := ⟨98305,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block95 : steps 16777215 512 state95 = state96 := by
  decide +kernel

def state97 : State := ⟨99329,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block96 : steps 16777215 512 state96 = state97 := by
  decide +kernel

def state98 : State := ⟨100353,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block97 : steps 16777215 512 state97 = state98 := by
  decide +kernel

def state99 : State := ⟨101377,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block98 : steps 16777215 512 state98 = state99 := by
  decide +kernel

def state100 : State := ⟨102401,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block99 : steps 16777215 512 state99 = state100 := by
  decide +kernel

def state101 : State := ⟨103425,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block100 : steps 16777215 512 state100 = state101 := by
  decide +kernel

def state102 : State := ⟨104449,155623531109231377980226903369,[2,11,107,197,1621],false⟩
theorem block101 : steps 16777215 512 state101 = state102 := by
  decide +kernel

def state103 : State := ⟨105473,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block102 : steps 16777215 512 state102 = state103 := by
  decide +kernel

def state104 : State := ⟨106497,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block103 : steps 16777215 512 state103 = state104 := by
  decide +kernel

def state105 : State := ⟨107521,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block104 : steps 16777215 512 state104 = state105 := by
  decide +kernel

def state106 : State := ⟨108545,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block105 : steps 16777215 512 state105 = state106 := by
  decide +kernel

def state107 : State := ⟨109569,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block106 : steps 16777215 512 state106 = state107 := by
  decide +kernel

def state108 : State := ⟨110593,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block107 : steps 16777215 512 state107 = state108 := by
  decide +kernel

def state109 : State := ⟨111617,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block108 : steps 16777215 512 state108 = state109 := by
  decide +kernel

def state110 : State := ⟨112641,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block109 : steps 16777215 512 state109 = state110 := by
  decide +kernel

def state111 : State := ⟨113665,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block110 : steps 16777215 512 state110 = state111 := by
  decide +kernel

def state112 : State := ⟨114689,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block111 : steps 16777215 512 state111 = state112 := by
  decide +kernel

def state113 : State := ⟨115713,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block112 : steps 16777215 512 state112 = state113 := by
  decide +kernel

def state114 : State := ⟨116737,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block113 : steps 16777215 512 state113 = state114 := by
  decide +kernel

def state115 : State := ⟨117761,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block114 : steps 16777215 512 state114 = state115 := by
  decide +kernel

def state116 : State := ⟨118785,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block115 : steps 16777215 512 state115 = state116 := by
  decide +kernel

def state117 : State := ⟨119809,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block116 : steps 16777215 512 state116 = state117 := by
  decide +kernel

def state118 : State := ⟨120833,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block117 : steps 16777215 512 state117 = state118 := by
  decide +kernel

def state119 : State := ⟨121857,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block118 : steps 16777215 512 state118 = state119 := by
  decide +kernel

def state120 : State := ⟨122881,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block119 : steps 16777215 512 state119 = state120 := by
  decide +kernel

def state121 : State := ⟨123905,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block120 : steps 16777215 512 state120 = state121 := by
  decide +kernel

def state122 : State := ⟨124929,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block121 : steps 16777215 512 state121 = state122 := by
  decide +kernel

def state123 : State := ⟨125953,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block122 : steps 16777215 512 state122 = state123 := by
  decide +kernel

def state124 : State := ⟨126977,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block123 : steps 16777215 512 state123 = state124 := by
  decide +kernel

def state125 : State := ⟨128001,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block124 : steps 16777215 512 state124 = state125 := by
  decide +kernel

def state126 : State := ⟨129025,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block125 : steps 16777215 512 state125 = state126 := by
  decide +kernel

def state127 : State := ⟨130049,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block126 : steps 16777215 512 state126 = state127 := by
  decide +kernel

def state128 : State := ⟨131073,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block127 : steps 16777215 512 state127 = state128 := by
  decide +kernel

def state129 : State := ⟨132097,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block128 : steps 16777215 512 state128 = state129 := by
  decide +kernel

def state130 : State := ⟨133121,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block129 : steps 16777215 512 state129 = state130 := by
  decide +kernel

def state131 : State := ⟨134145,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block130 : steps 16777215 512 state130 = state131 := by
  decide +kernel

def state132 : State := ⟨135169,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block131 : steps 16777215 512 state131 = state132 := by
  decide +kernel

def state133 : State := ⟨136193,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block132 : steps 16777215 512 state132 = state133 := by
  decide +kernel

def state134 : State := ⟨137217,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block133 : steps 16777215 512 state133 = state134 := by
  decide +kernel

def state135 : State := ⟨138241,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block134 : steps 16777215 512 state134 = state135 := by
  decide +kernel

def state136 : State := ⟨139265,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block135 : steps 16777215 512 state135 = state136 := by
  decide +kernel

def state137 : State := ⟨140289,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block136 : steps 16777215 512 state136 = state137 := by
  decide +kernel

def state138 : State := ⟨141313,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block137 : steps 16777215 512 state137 = state138 := by
  decide +kernel

def state139 : State := ⟨142337,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block138 : steps 16777215 512 state138 = state139 := by
  decide +kernel

def state140 : State := ⟨143361,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block139 : steps 16777215 512 state139 = state140 := by
  decide +kernel

def state141 : State := ⟨144385,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block140 : steps 16777215 512 state140 = state141 := by
  decide +kernel

def state142 : State := ⟨145409,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block141 : steps 16777215 512 state141 = state142 := by
  decide +kernel

def state143 : State := ⟨146433,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block142 : steps 16777215 512 state142 = state143 := by
  decide +kernel

def state144 : State := ⟨147457,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block143 : steps 16777215 512 state143 = state144 := by
  decide +kernel

def state145 : State := ⟨148481,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block144 : steps 16777215 512 state144 = state145 := by
  decide +kernel

def state146 : State := ⟨149505,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block145 : steps 16777215 512 state145 = state146 := by
  decide +kernel

def state147 : State := ⟨150529,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block146 : steps 16777215 512 state146 = state147 := by
  decide +kernel

def state148 : State := ⟨151553,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block147 : steps 16777215 512 state147 = state148 := by
  decide +kernel

def state149 : State := ⟨152577,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block148 : steps 16777215 512 state148 = state149 := by
  decide +kernel

def state150 : State := ⟨153601,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block149 : steps 16777215 512 state149 = state150 := by
  decide +kernel

def state151 : State := ⟨154625,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block150 : steps 16777215 512 state150 = state151 := by
  decide +kernel

def state152 : State := ⟨155649,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block151 : steps 16777215 512 state151 = state152 := by
  decide +kernel

def state153 : State := ⟨156673,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block152 : steps 16777215 512 state152 = state153 := by
  decide +kernel

def state154 : State := ⟨157697,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block153 : steps 16777215 512 state153 = state154 := by
  decide +kernel

def state155 : State := ⟨158721,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block154 : steps 16777215 512 state154 = state155 := by
  decide +kernel

def state156 : State := ⟨159745,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block155 : steps 16777215 512 state155 = state156 := by
  decide +kernel

def state157 : State := ⟨160769,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block156 : steps 16777215 512 state156 = state157 := by
  decide +kernel

def state158 : State := ⟨161793,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block157 : steps 16777215 512 state157 = state158 := by
  decide +kernel

def state159 : State := ⟨162817,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block158 : steps 16777215 512 state158 = state159 := by
  decide +kernel

def state160 : State := ⟨163841,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block159 : steps 16777215 512 state159 = state160 := by
  decide +kernel

def state161 : State := ⟨164865,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block160 : steps 16777215 512 state160 = state161 := by
  decide +kernel

def state162 : State := ⟨165889,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block161 : steps 16777215 512 state161 = state162 := by
  decide +kernel

def state163 : State := ⟨166913,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block162 : steps 16777215 512 state162 = state163 := by
  decide +kernel

def state164 : State := ⟨167937,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block163 : steps 16777215 512 state163 = state164 := by
  decide +kernel

def state165 : State := ⟨168961,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block164 : steps 16777215 512 state164 = state165 := by
  decide +kernel

def state166 : State := ⟨169985,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block165 : steps 16777215 512 state165 = state166 := by
  decide +kernel

def state167 : State := ⟨171009,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block166 : steps 16777215 512 state166 = state167 := by
  decide +kernel

def state168 : State := ⟨172033,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block167 : steps 16777215 512 state167 = state168 := by
  decide +kernel

def state169 : State := ⟨173057,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block168 : steps 16777215 512 state168 = state169 := by
  decide +kernel

def state170 : State := ⟨174081,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block169 : steps 16777215 512 state169 = state170 := by
  decide +kernel

def state171 : State := ⟨175105,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block170 : steps 16777215 512 state170 = state171 := by
  decide +kernel

def state172 : State := ⟨176129,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block171 : steps 16777215 512 state171 = state172 := by
  decide +kernel

def state173 : State := ⟨177153,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block172 : steps 16777215 512 state172 = state173 := by
  decide +kernel

def state174 : State := ⟨178177,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block173 : steps 16777215 512 state173 = state174 := by
  decide +kernel

def state175 : State := ⟨179201,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block174 : steps 16777215 512 state174 = state175 := by
  decide +kernel

def state176 : State := ⟨180225,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block175 : steps 16777215 512 state175 = state176 := by
  decide +kernel

def state177 : State := ⟨181249,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block176 : steps 16777215 512 state176 = state177 := by
  decide +kernel

def state178 : State := ⟨182273,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block177 : steps 16777215 512 state177 = state178 := by
  decide +kernel

def state179 : State := ⟨183297,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block178 : steps 16777215 512 state178 = state179 := by
  decide +kernel

def state180 : State := ⟨184321,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block179 : steps 16777215 512 state179 = state180 := by
  decide +kernel

def state181 : State := ⟨185345,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block180 : steps 16777215 512 state180 = state181 := by
  decide +kernel

def state182 : State := ⟨186369,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block181 : steps 16777215 512 state181 = state182 := by
  decide +kernel

def state183 : State := ⟨187393,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block182 : steps 16777215 512 state182 = state183 := by
  decide +kernel

def state184 : State := ⟨188417,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block183 : steps 16777215 512 state183 = state184 := by
  decide +kernel

def state185 : State := ⟨189441,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block184 : steps 16777215 512 state184 = state185 := by
  decide +kernel

def state186 : State := ⟨190465,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block185 : steps 16777215 512 state185 = state186 := by
  decide +kernel

def state187 : State := ⟨191489,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block186 : steps 16777215 512 state186 = state187 := by
  decide +kernel

def state188 : State := ⟨192513,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block187 : steps 16777215 512 state187 = state188 := by
  decide +kernel

def state189 : State := ⟨193537,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block188 : steps 16777215 512 state188 = state189 := by
  decide +kernel

def state190 : State := ⟨194561,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block189 : steps 16777215 512 state189 = state190 := by
  decide +kernel

def state191 : State := ⟨195585,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block190 : steps 16777215 512 state190 = state191 := by
  decide +kernel

def state192 : State := ⟨196609,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block191 : steps 16777215 512 state191 = state192 := by
  decide +kernel

def state193 : State := ⟨197633,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block192 : steps 16777215 512 state192 = state193 := by
  decide +kernel

def state194 : State := ⟨198657,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block193 : steps 16777215 512 state193 = state194 := by
  decide +kernel

def state195 : State := ⟨199681,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block194 : steps 16777215 512 state194 = state195 := by
  decide +kernel

def state196 : State := ⟨200705,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block195 : steps 16777215 512 state195 = state196 := by
  decide +kernel

def state197 : State := ⟨201729,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block196 : steps 16777215 512 state196 = state197 := by
  decide +kernel

def state198 : State := ⟨202753,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block197 : steps 16777215 512 state197 = state198 := by
  decide +kernel

def state199 : State := ⟨203777,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block198 : steps 16777215 512 state198 = state199 := by
  decide +kernel

def state200 : State := ⟨204801,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block199 : steps 16777215 512 state199 = state200 := by
  decide +kernel

def state201 : State := ⟨205825,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block200 : steps 16777215 512 state200 = state201 := by
  decide +kernel

def state202 : State := ⟨206849,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block201 : steps 16777215 512 state201 = state202 := by
  decide +kernel

def state203 : State := ⟨207873,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block202 : steps 16777215 512 state202 = state203 := by
  decide +kernel

def state204 : State := ⟨208897,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block203 : steps 16777215 512 state203 = state204 := by
  decide +kernel

def state205 : State := ⟨209921,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block204 : steps 16777215 512 state204 = state205 := by
  decide +kernel

def state206 : State := ⟨210945,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block205 : steps 16777215 512 state205 = state206 := by
  decide +kernel

def state207 : State := ⟨211969,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block206 : steps 16777215 512 state206 = state207 := by
  decide +kernel

def state208 : State := ⟨212993,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block207 : steps 16777215 512 state207 = state208 := by
  decide +kernel

def state209 : State := ⟨214017,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block208 : steps 16777215 512 state208 = state209 := by
  decide +kernel

def state210 : State := ⟨215041,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block209 : steps 16777215 512 state209 = state210 := by
  decide +kernel

def state211 : State := ⟨216065,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block210 : steps 16777215 512 state210 = state211 := by
  decide +kernel

def state212 : State := ⟨217089,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block211 : steps 16777215 512 state211 = state212 := by
  decide +kernel

def state213 : State := ⟨218113,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block212 : steps 16777215 512 state212 = state213 := by
  decide +kernel

def state214 : State := ⟨219137,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block213 : steps 16777215 512 state213 = state214 := by
  decide +kernel

def state215 : State := ⟨220161,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block214 : steps 16777215 512 state214 = state215 := by
  decide +kernel

def state216 : State := ⟨221185,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block215 : steps 16777215 512 state215 = state216 := by
  decide +kernel

def state217 : State := ⟨222209,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block216 : steps 16777215 512 state216 = state217 := by
  decide +kernel

def state218 : State := ⟨223233,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block217 : steps 16777215 512 state217 = state218 := by
  decide +kernel

def state219 : State := ⟨224257,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block218 : steps 16777215 512 state218 = state219 := by
  decide +kernel

def state220 : State := ⟨225281,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block219 : steps 16777215 512 state219 = state220 := by
  decide +kernel

def state221 : State := ⟨226305,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block220 : steps 16777215 512 state220 = state221 := by
  decide +kernel

def state222 : State := ⟨227329,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block221 : steps 16777215 512 state221 = state222 := by
  decide +kernel

def state223 : State := ⟨228353,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block222 : steps 16777215 512 state222 = state223 := by
  decide +kernel

def state224 : State := ⟨229377,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block223 : steps 16777215 512 state223 = state224 := by
  decide +kernel

def state225 : State := ⟨230401,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block224 : steps 16777215 512 state224 = state225 := by
  decide +kernel

def state226 : State := ⟨231425,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block225 : steps 16777215 512 state225 = state226 := by
  decide +kernel

def state227 : State := ⟨232449,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block226 : steps 16777215 512 state226 = state227 := by
  decide +kernel

def state228 : State := ⟨233473,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block227 : steps 16777215 512 state227 = state228 := by
  decide +kernel

def state229 : State := ⟨234497,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block228 : steps 16777215 512 state228 = state229 := by
  decide +kernel

def state230 : State := ⟨235521,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block229 : steps 16777215 512 state229 = state230 := by
  decide +kernel

def state231 : State := ⟨236545,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block230 : steps 16777215 512 state230 = state231 := by
  decide +kernel

def state232 : State := ⟨237569,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block231 : steps 16777215 512 state231 = state232 := by
  decide +kernel

def state233 : State := ⟨238593,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block232 : steps 16777215 512 state232 = state233 := by
  decide +kernel

def state234 : State := ⟨239617,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block233 : steps 16777215 512 state233 = state234 := by
  decide +kernel

def state235 : State := ⟨240641,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block234 : steps 16777215 512 state234 = state235 := by
  decide +kernel

def state236 : State := ⟨241665,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block235 : steps 16777215 512 state235 = state236 := by
  decide +kernel

def state237 : State := ⟨242689,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block236 : steps 16777215 512 state236 = state237 := by
  decide +kernel

def state238 : State := ⟨243713,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block237 : steps 16777215 512 state237 = state238 := by
  decide +kernel

def state239 : State := ⟨244737,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block238 : steps 16777215 512 state238 = state239 := by
  decide +kernel

def state240 : State := ⟨245761,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block239 : steps 16777215 512 state239 = state240 := by
  decide +kernel

def state241 : State := ⟨246785,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block240 : steps 16777215 512 state240 = state241 := by
  decide +kernel

def state242 : State := ⟨247809,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block241 : steps 16777215 512 state241 = state242 := by
  decide +kernel

def state243 : State := ⟨248833,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block242 : steps 16777215 512 state242 = state243 := by
  decide +kernel

def state244 : State := ⟨249857,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block243 : steps 16777215 512 state243 = state244 := by
  decide +kernel

def state245 : State := ⟨250881,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block244 : steps 16777215 512 state244 = state245 := by
  decide +kernel

def state246 : State := ⟨251905,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block245 : steps 16777215 512 state245 = state246 := by
  decide +kernel

def state247 : State := ⟨252929,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block246 : steps 16777215 512 state246 = state247 := by
  decide +kernel

def state248 : State := ⟨253953,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block247 : steps 16777215 512 state247 = state248 := by
  decide +kernel

def state249 : State := ⟨254977,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block248 : steps 16777215 512 state248 = state249 := by
  decide +kernel

def state250 : State := ⟨256001,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block249 : steps 16777215 512 state249 = state250 := by
  decide +kernel

def state251 : State := ⟨257025,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block250 : steps 16777215 512 state250 = state251 := by
  decide +kernel

def state252 : State := ⟨258049,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block251 : steps 16777215 512 state251 = state252 := by
  decide +kernel

def state253 : State := ⟨259073,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block252 : steps 16777215 512 state252 = state253 := by
  decide +kernel

def state254 : State := ⟨260097,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block253 : steps 16777215 512 state253 = state254 := by
  decide +kernel

def state255 : State := ⟨261121,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block254 : steps 16777215 512 state254 = state255 := by
  decide +kernel

def state256 : State := ⟨262145,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block255 : steps 16777215 512 state255 = state256 := by
  decide +kernel

def state257 : State := ⟨263169,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block256 : steps 16777215 512 state256 = state257 := by
  decide +kernel

def state258 : State := ⟨264193,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block257 : steps 16777215 512 state257 = state258 := by
  decide +kernel

def state259 : State := ⟨265217,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block258 : steps 16777215 512 state258 = state259 := by
  decide +kernel

def state260 : State := ⟨266241,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block259 : steps 16777215 512 state259 = state260 := by
  decide +kernel

def state261 : State := ⟨267265,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block260 : steps 16777215 512 state260 = state261 := by
  decide +kernel

def state262 : State := ⟨268289,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block261 : steps 16777215 512 state261 = state262 := by
  decide +kernel

def state263 : State := ⟨269313,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block262 : steps 16777215 512 state262 = state263 := by
  decide +kernel

def state264 : State := ⟨270337,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block263 : steps 16777215 512 state263 = state264 := by
  decide +kernel

def state265 : State := ⟨271361,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block264 : steps 16777215 512 state264 = state265 := by
  decide +kernel

def state266 : State := ⟨272385,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block265 : steps 16777215 512 state265 = state266 := by
  decide +kernel

def state267 : State := ⟨273409,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block266 : steps 16777215 512 state266 = state267 := by
  decide +kernel

def state268 : State := ⟨274433,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block267 : steps 16777215 512 state267 = state268 := by
  decide +kernel

def state269 : State := ⟨275457,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block268 : steps 16777215 512 state268 = state269 := by
  decide +kernel

def state270 : State := ⟨276481,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block269 : steps 16777215 512 state269 = state270 := by
  decide +kernel

def state271 : State := ⟨277505,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block270 : steps 16777215 512 state270 = state271 := by
  decide +kernel

def state272 : State := ⟨278529,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block271 : steps 16777215 512 state271 = state272 := by
  decide +kernel

def state273 : State := ⟨279553,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block272 : steps 16777215 512 state272 = state273 := by
  decide +kernel

def state274 : State := ⟨280577,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block273 : steps 16777215 512 state273 = state274 := by
  decide +kernel

def state275 : State := ⟨281601,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block274 : steps 16777215 512 state274 = state275 := by
  decide +kernel

def state276 : State := ⟨282625,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block275 : steps 16777215 512 state275 = state276 := by
  decide +kernel

def state277 : State := ⟨283649,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block276 : steps 16777215 512 state276 = state277 := by
  decide +kernel

def state278 : State := ⟨284673,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block277 : steps 16777215 512 state277 = state278 := by
  decide +kernel

def state279 : State := ⟨285697,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block278 : steps 16777215 512 state278 = state279 := by
  decide +kernel

def state280 : State := ⟨286721,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block279 : steps 16777215 512 state279 = state280 := by
  decide +kernel

def state281 : State := ⟨287745,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block280 : steps 16777215 512 state280 = state281 := by
  decide +kernel

def state282 : State := ⟨288769,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block281 : steps 16777215 512 state281 = state282 := by
  decide +kernel

def state283 : State := ⟨289793,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block282 : steps 16777215 512 state282 = state283 := by
  decide +kernel

def state284 : State := ⟨290817,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block283 : steps 16777215 512 state283 = state284 := by
  decide +kernel

def state285 : State := ⟨291841,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block284 : steps 16777215 512 state284 = state285 := by
  decide +kernel

def state286 : State := ⟨292865,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block285 : steps 16777215 512 state285 = state286 := by
  decide +kernel

def state287 : State := ⟨293889,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block286 : steps 16777215 512 state286 = state287 := by
  decide +kernel

def state288 : State := ⟨294913,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block287 : steps 16777215 512 state287 = state288 := by
  decide +kernel

def state289 : State := ⟨295937,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block288 : steps 16777215 512 state288 = state289 := by
  decide +kernel

def state290 : State := ⟨296961,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block289 : steps 16777215 512 state289 = state290 := by
  decide +kernel

def state291 : State := ⟨297985,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block290 : steps 16777215 512 state290 = state291 := by
  decide +kernel

def state292 : State := ⟨299009,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block291 : steps 16777215 512 state291 = state292 := by
  decide +kernel

def state293 : State := ⟨300033,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block292 : steps 16777215 512 state292 = state293 := by
  decide +kernel

def state294 : State := ⟨301057,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block293 : steps 16777215 512 state293 = state294 := by
  decide +kernel

def state295 : State := ⟨302081,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block294 : steps 16777215 512 state294 = state295 := by
  decide +kernel

def state296 : State := ⟨303105,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block295 : steps 16777215 512 state295 = state296 := by
  decide +kernel

def state297 : State := ⟨304129,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block296 : steps 16777215 512 state296 = state297 := by
  decide +kernel

def state298 : State := ⟨305153,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block297 : steps 16777215 512 state297 = state298 := by
  decide +kernel

def state299 : State := ⟨306177,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block298 : steps 16777215 512 state298 = state299 := by
  decide +kernel

def state300 : State := ⟨307201,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block299 : steps 16777215 512 state299 = state300 := by
  decide +kernel

def state301 : State := ⟨308225,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block300 : steps 16777215 512 state300 = state301 := by
  decide +kernel

def state302 : State := ⟨309249,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block301 : steps 16777215 512 state301 = state302 := by
  decide +kernel

def state303 : State := ⟨310273,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block302 : steps 16777215 512 state302 = state303 := by
  decide +kernel

def state304 : State := ⟨311297,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block303 : steps 16777215 512 state303 = state304 := by
  decide +kernel

def state305 : State := ⟨312321,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block304 : steps 16777215 512 state304 = state305 := by
  decide +kernel

def state306 : State := ⟨313345,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block305 : steps 16777215 512 state305 = state306 := by
  decide +kernel

def state307 : State := ⟨314369,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block306 : steps 16777215 512 state306 = state307 := by
  decide +kernel

def state308 : State := ⟨315393,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block307 : steps 16777215 512 state307 = state308 := by
  decide +kernel

def state309 : State := ⟨316417,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block308 : steps 16777215 512 state308 = state309 := by
  decide +kernel

def state310 : State := ⟨317441,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block309 : steps 16777215 512 state309 = state310 := by
  decide +kernel

def state311 : State := ⟨318465,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block310 : steps 16777215 512 state310 = state311 := by
  decide +kernel

def state312 : State := ⟨319489,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block311 : steps 16777215 512 state311 = state312 := by
  decide +kernel

def state313 : State := ⟨320513,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block312 : steps 16777215 512 state312 = state313 := by
  decide +kernel

def state314 : State := ⟨321537,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block313 : steps 16777215 512 state313 = state314 := by
  decide +kernel

def state315 : State := ⟨322561,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block314 : steps 16777215 512 state314 = state315 := by
  decide +kernel

def state316 : State := ⟨323585,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block315 : steps 16777215 512 state315 = state316 := by
  decide +kernel

def state317 : State := ⟨324609,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block316 : steps 16777215 512 state316 = state317 := by
  decide +kernel

def state318 : State := ⟨325633,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block317 : steps 16777215 512 state317 = state318 := by
  decide +kernel

def state319 : State := ⟨326657,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block318 : steps 16777215 512 state318 = state319 := by
  decide +kernel

def state320 : State := ⟨327681,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block319 : steps 16777215 512 state319 = state320 := by
  decide +kernel

def state321 : State := ⟨328705,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block320 : steps 16777215 512 state320 = state321 := by
  decide +kernel

def state322 : State := ⟨329729,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block321 : steps 16777215 512 state321 = state322 := by
  decide +kernel

def state323 : State := ⟨330753,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block322 : steps 16777215 512 state322 = state323 := by
  decide +kernel

def state324 : State := ⟨331777,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block323 : steps 16777215 512 state323 = state324 := by
  decide +kernel

def state325 : State := ⟨332801,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block324 : steps 16777215 512 state324 = state325 := by
  decide +kernel

def state326 : State := ⟨333825,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block325 : steps 16777215 512 state325 = state326 := by
  decide +kernel

def state327 : State := ⟨334849,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block326 : steps 16777215 512 state326 = state327 := by
  decide +kernel

def state328 : State := ⟨335873,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block327 : steps 16777215 512 state327 = state328 := by
  decide +kernel

def state329 : State := ⟨336897,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block328 : steps 16777215 512 state328 = state329 := by
  decide +kernel

def state330 : State := ⟨337921,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block329 : steps 16777215 512 state329 = state330 := by
  decide +kernel

def state331 : State := ⟨338945,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block330 : steps 16777215 512 state330 = state331 := by
  decide +kernel

def state332 : State := ⟨339969,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block331 : steps 16777215 512 state331 = state332 := by
  decide +kernel

def state333 : State := ⟨340993,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block332 : steps 16777215 512 state332 = state333 := by
  decide +kernel

def state334 : State := ⟨342017,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block333 : steps 16777215 512 state333 = state334 := by
  decide +kernel

def state335 : State := ⟨343041,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block334 : steps 16777215 512 state334 = state335 := by
  decide +kernel

def state336 : State := ⟨344065,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block335 : steps 16777215 512 state335 = state336 := by
  decide +kernel

def state337 : State := ⟨345089,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block336 : steps 16777215 512 state336 = state337 := by
  decide +kernel

def state338 : State := ⟨346113,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block337 : steps 16777215 512 state337 = state338 := by
  decide +kernel

def state339 : State := ⟨347137,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block338 : steps 16777215 512 state338 = state339 := by
  decide +kernel

def state340 : State := ⟨348161,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block339 : steps 16777215 512 state339 = state340 := by
  decide +kernel

def state341 : State := ⟨349185,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block340 : steps 16777215 512 state340 = state341 := by
  decide +kernel

def state342 : State := ⟨350209,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block341 : steps 16777215 512 state341 = state342 := by
  decide +kernel

def state343 : State := ⟨351233,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block342 : steps 16777215 512 state342 = state343 := by
  decide +kernel

def state344 : State := ⟨352257,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block343 : steps 16777215 512 state343 = state344 := by
  decide +kernel

def state345 : State := ⟨353281,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block344 : steps 16777215 512 state344 = state345 := by
  decide +kernel

def state346 : State := ⟨354305,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block345 : steps 16777215 512 state345 = state346 := by
  decide +kernel

def state347 : State := ⟨355329,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block346 : steps 16777215 512 state346 = state347 := by
  decide +kernel

def state348 : State := ⟨356353,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block347 : steps 16777215 512 state347 = state348 := by
  decide +kernel

def state349 : State := ⟨357377,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block348 : steps 16777215 512 state348 = state349 := by
  decide +kernel

def state350 : State := ⟨358401,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block349 : steps 16777215 512 state349 = state350 := by
  decide +kernel

def state351 : State := ⟨359425,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block350 : steps 16777215 512 state350 = state351 := by
  decide +kernel

def state352 : State := ⟨360449,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block351 : steps 16777215 512 state351 = state352 := by
  decide +kernel

def state353 : State := ⟨361473,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block352 : steps 16777215 512 state352 = state353 := by
  decide +kernel

def state354 : State := ⟨362497,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block353 : steps 16777215 512 state353 = state354 := by
  decide +kernel

def state355 : State := ⟨363521,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block354 : steps 16777215 512 state354 = state355 := by
  decide +kernel

def state356 : State := ⟨364545,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block355 : steps 16777215 512 state355 = state356 := by
  decide +kernel

def state357 : State := ⟨365569,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block356 : steps 16777215 512 state356 = state357 := by
  decide +kernel

def state358 : State := ⟨366593,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block357 : steps 16777215 512 state357 = state358 := by
  decide +kernel

def state359 : State := ⟨367617,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block358 : steps 16777215 512 state358 = state359 := by
  decide +kernel

def state360 : State := ⟨368641,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block359 : steps 16777215 512 state359 = state360 := by
  decide +kernel

def state361 : State := ⟨369665,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block360 : steps 16777215 512 state360 = state361 := by
  decide +kernel

def state362 : State := ⟨370689,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block361 : steps 16777215 512 state361 = state362 := by
  decide +kernel

def state363 : State := ⟨371713,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block362 : steps 16777215 512 state362 = state363 := by
  decide +kernel

def state364 : State := ⟨372737,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block363 : steps 16777215 512 state363 = state364 := by
  decide +kernel

def state365 : State := ⟨373761,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block364 : steps 16777215 512 state364 = state365 := by
  decide +kernel

def state366 : State := ⟨374785,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block365 : steps 16777215 512 state365 = state366 := by
  decide +kernel

def state367 : State := ⟨375809,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block366 : steps 16777215 512 state366 = state367 := by
  decide +kernel

def state368 : State := ⟨376833,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block367 : steps 16777215 512 state367 = state368 := by
  decide +kernel

def state369 : State := ⟨377857,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block368 : steps 16777215 512 state368 = state369 := by
  decide +kernel

def state370 : State := ⟨378881,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block369 : steps 16777215 512 state369 = state370 := by
  decide +kernel

def state371 : State := ⟨379905,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block370 : steps 16777215 512 state370 = state371 := by
  decide +kernel

def state372 : State := ⟨380929,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block371 : steps 16777215 512 state371 = state372 := by
  decide +kernel

def state373 : State := ⟨381953,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block372 : steps 16777215 512 state372 = state373 := by
  decide +kernel

def state374 : State := ⟨382977,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block373 : steps 16777215 512 state373 = state374 := by
  decide +kernel

def state375 : State := ⟨384001,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block374 : steps 16777215 512 state374 = state375 := by
  decide +kernel

def state376 : State := ⟨385025,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block375 : steps 16777215 512 state375 = state376 := by
  decide +kernel

def state377 : State := ⟨386049,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block376 : steps 16777215 512 state376 = state377 := by
  decide +kernel

def state378 : State := ⟨387073,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block377 : steps 16777215 512 state377 = state378 := by
  decide +kernel

def state379 : State := ⟨388097,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block378 : steps 16777215 512 state378 = state379 := by
  decide +kernel

def state380 : State := ⟨389121,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block379 : steps 16777215 512 state379 = state380 := by
  decide +kernel

def state381 : State := ⟨390145,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block380 : steps 16777215 512 state380 = state381 := by
  decide +kernel

def state382 : State := ⟨391169,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block381 : steps 16777215 512 state381 = state382 := by
  decide +kernel

def state383 : State := ⟨392193,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block382 : steps 16777215 512 state382 = state383 := by
  decide +kernel

def state384 : State := ⟨393217,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block383 : steps 16777215 512 state383 = state384 := by
  decide +kernel

def state385 : State := ⟨394241,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block384 : steps 16777215 512 state384 = state385 := by
  decide +kernel

def state386 : State := ⟨395265,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block385 : steps 16777215 512 state385 = state386 := by
  decide +kernel

def state387 : State := ⟨396289,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block386 : steps 16777215 512 state386 = state387 := by
  decide +kernel

def state388 : State := ⟨397313,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block387 : steps 16777215 512 state387 = state388 := by
  decide +kernel

def state389 : State := ⟨398337,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block388 : steps 16777215 512 state388 = state389 := by
  decide +kernel

def state390 : State := ⟨399361,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block389 : steps 16777215 512 state389 = state390 := by
  decide +kernel

def state391 : State := ⟨400385,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block390 : steps 16777215 512 state390 = state391 := by
  decide +kernel

def state392 : State := ⟨401409,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block391 : steps 16777215 512 state391 = state392 := by
  decide +kernel

def state393 : State := ⟨402433,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block392 : steps 16777215 512 state392 = state393 := by
  decide +kernel

def state394 : State := ⟨403457,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block393 : steps 16777215 512 state393 = state394 := by
  decide +kernel

def state395 : State := ⟨404481,1480113094635224199235583,[2,11,107,197,1621,105143],false⟩
theorem block394 : steps 16777215 512 state394 = state395 := by
  decide +kernel

def state396 : State := ⟨405505,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block395 : steps 16777215 512 state395 = state396 := by
  decide +kernel

def state397 : State := ⟨406529,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block396 : steps 16777215 512 state396 = state397 := by
  decide +kernel

def state398 : State := ⟨407553,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block397 : steps 16777215 512 state397 = state398 := by
  decide +kernel

def state399 : State := ⟨408577,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block398 : steps 16777215 512 state398 = state399 := by
  decide +kernel

def state400 : State := ⟨409601,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block399 : steps 16777215 512 state399 = state400 := by
  decide +kernel

def state401 : State := ⟨410625,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block400 : steps 16777215 512 state400 = state401 := by
  decide +kernel

def state402 : State := ⟨411649,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block401 : steps 16777215 512 state401 = state402 := by
  decide +kernel

def state403 : State := ⟨412673,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block402 : steps 16777215 512 state402 = state403 := by
  decide +kernel

def state404 : State := ⟨413697,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block403 : steps 16777215 512 state403 = state404 := by
  decide +kernel

def state405 : State := ⟨414721,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block404 : steps 16777215 512 state404 = state405 := by
  decide +kernel

def state406 : State := ⟨415745,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block405 : steps 16777215 512 state405 = state406 := by
  decide +kernel

def state407 : State := ⟨416769,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block406 : steps 16777215 512 state406 = state407 := by
  decide +kernel

def state408 : State := ⟨417793,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block407 : steps 16777215 512 state407 = state408 := by
  decide +kernel

def state409 : State := ⟨418817,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block408 : steps 16777215 512 state408 = state409 := by
  decide +kernel

def state410 : State := ⟨419841,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block409 : steps 16777215 512 state409 = state410 := by
  decide +kernel

def state411 : State := ⟨420865,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block410 : steps 16777215 512 state410 = state411 := by
  decide +kernel

def state412 : State := ⟨421889,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block411 : steps 16777215 512 state411 = state412 := by
  decide +kernel

def state413 : State := ⟨422913,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block412 : steps 16777215 512 state412 = state413 := by
  decide +kernel

def state414 : State := ⟨423937,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block413 : steps 16777215 512 state413 = state414 := by
  decide +kernel

def state415 : State := ⟨424961,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block414 : steps 16777215 512 state414 = state415 := by
  decide +kernel

def state416 : State := ⟨425985,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block415 : steps 16777215 512 state415 = state416 := by
  decide +kernel

def state417 : State := ⟨427009,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block416 : steps 16777215 512 state416 = state417 := by
  decide +kernel

def state418 : State := ⟨428033,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block417 : steps 16777215 512 state417 = state418 := by
  decide +kernel

def state419 : State := ⟨429057,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block418 : steps 16777215 512 state418 = state419 := by
  decide +kernel

def state420 : State := ⟨430081,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block419 : steps 16777215 512 state419 = state420 := by
  decide +kernel

def state421 : State := ⟨431105,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block420 : steps 16777215 512 state420 = state421 := by
  decide +kernel

def state422 : State := ⟨432129,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block421 : steps 16777215 512 state421 = state422 := by
  decide +kernel

def state423 : State := ⟨433153,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block422 : steps 16777215 512 state422 = state423 := by
  decide +kernel

def state424 : State := ⟨434177,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block423 : steps 16777215 512 state423 = state424 := by
  decide +kernel

def state425 : State := ⟨435201,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block424 : steps 16777215 512 state424 = state425 := by
  decide +kernel

def state426 : State := ⟨436225,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block425 : steps 16777215 512 state425 = state426 := by
  decide +kernel

def state427 : State := ⟨437249,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block426 : steps 16777215 512 state426 = state427 := by
  decide +kernel

def state428 : State := ⟨438273,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block427 : steps 16777215 512 state427 = state428 := by
  decide +kernel

def state429 : State := ⟨439297,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block428 : steps 16777215 512 state428 = state429 := by
  decide +kernel

def state430 : State := ⟨440321,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block429 : steps 16777215 512 state429 = state430 := by
  decide +kernel

def state431 : State := ⟨441345,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block430 : steps 16777215 512 state430 = state431 := by
  decide +kernel

def state432 : State := ⟨442369,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block431 : steps 16777215 512 state431 = state432 := by
  decide +kernel

def state433 : State := ⟨443393,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block432 : steps 16777215 512 state432 = state433 := by
  decide +kernel

def state434 : State := ⟨444417,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block433 : steps 16777215 512 state433 = state434 := by
  decide +kernel

def state435 : State := ⟨445441,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block434 : steps 16777215 512 state434 = state435 := by
  decide +kernel

def state436 : State := ⟨446465,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block435 : steps 16777215 512 state435 = state436 := by
  decide +kernel

def state437 : State := ⟨447489,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block436 : steps 16777215 512 state436 = state437 := by
  decide +kernel

def state438 : State := ⟨448513,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block437 : steps 16777215 512 state437 = state438 := by
  decide +kernel

def state439 : State := ⟨449537,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block438 : steps 16777215 512 state438 = state439 := by
  decide +kernel

def state440 : State := ⟨450561,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block439 : steps 16777215 512 state439 = state440 := by
  decide +kernel

def state441 : State := ⟨451585,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block440 : steps 16777215 512 state440 = state441 := by
  decide +kernel

def state442 : State := ⟨452609,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block441 : steps 16777215 512 state441 = state442 := by
  decide +kernel

def state443 : State := ⟨453633,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block442 : steps 16777215 512 state442 = state443 := by
  decide +kernel

def state444 : State := ⟨454657,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block443 : steps 16777215 512 state443 = state444 := by
  decide +kernel

def state445 : State := ⟨455681,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block444 : steps 16777215 512 state444 = state445 := by
  decide +kernel

def state446 : State := ⟨456705,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block445 : steps 16777215 512 state445 = state446 := by
  decide +kernel

def state447 : State := ⟨457729,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block446 : steps 16777215 512 state446 = state447 := by
  decide +kernel

def state448 : State := ⟨458753,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block447 : steps 16777215 512 state447 = state448 := by
  decide +kernel

def state449 : State := ⟨459777,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block448 : steps 16777215 512 state448 = state449 := by
  decide +kernel

def state450 : State := ⟨460801,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block449 : steps 16777215 512 state449 = state450 := by
  decide +kernel

def state451 : State := ⟨461825,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block450 : steps 16777215 512 state450 = state451 := by
  decide +kernel

def state452 : State := ⟨462849,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block451 : steps 16777215 512 state451 = state452 := by
  decide +kernel

def state453 : State := ⟨463873,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block452 : steps 16777215 512 state452 = state453 := by
  decide +kernel

def state454 : State := ⟨464897,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block453 : steps 16777215 512 state453 = state454 := by
  decide +kernel

def state455 : State := ⟨465921,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block454 : steps 16777215 512 state454 = state455 := by
  decide +kernel

def state456 : State := ⟨466945,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block455 : steps 16777215 512 state455 = state456 := by
  decide +kernel

def state457 : State := ⟨467969,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block456 : steps 16777215 512 state456 = state457 := by
  decide +kernel

def state458 : State := ⟨468993,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block457 : steps 16777215 512 state457 = state458 := by
  decide +kernel

def state459 : State := ⟨470017,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block458 : steps 16777215 512 state458 = state459 := by
  decide +kernel

def state460 : State := ⟨471041,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block459 : steps 16777215 512 state459 = state460 := by
  decide +kernel

def state461 : State := ⟨472065,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block460 : steps 16777215 512 state460 = state461 := by
  decide +kernel

def state462 : State := ⟨473089,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block461 : steps 16777215 512 state461 = state462 := by
  decide +kernel

def state463 : State := ⟨474113,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block462 : steps 16777215 512 state462 = state463 := by
  decide +kernel

def state464 : State := ⟨475137,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block463 : steps 16777215 512 state463 = state464 := by
  decide +kernel

def state465 : State := ⟨476161,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block464 : steps 16777215 512 state464 = state465 := by
  decide +kernel

def state466 : State := ⟨477185,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block465 : steps 16777215 512 state465 = state466 := by
  decide +kernel

def state467 : State := ⟨478209,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block466 : steps 16777215 512 state466 = state467 := by
  decide +kernel

def state468 : State := ⟨479233,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block467 : steps 16777215 512 state467 = state468 := by
  decide +kernel

def state469 : State := ⟨480257,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block468 : steps 16777215 512 state468 = state469 := by
  decide +kernel

def state470 : State := ⟨481281,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block469 : steps 16777215 512 state469 = state470 := by
  decide +kernel

def state471 : State := ⟨482305,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block470 : steps 16777215 512 state470 = state471 := by
  decide +kernel

def state472 : State := ⟨483329,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block471 : steps 16777215 512 state471 = state472 := by
  decide +kernel

def state473 : State := ⟨484353,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block472 : steps 16777215 512 state472 = state473 := by
  decide +kernel

def state474 : State := ⟨485377,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block473 : steps 16777215 512 state473 = state474 := by
  decide +kernel

def state475 : State := ⟨486401,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block474 : steps 16777215 512 state474 = state475 := by
  decide +kernel

def state476 : State := ⟨487425,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block475 : steps 16777215 512 state475 = state476 := by
  decide +kernel

def state477 : State := ⟨488449,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block476 : steps 16777215 512 state476 = state477 := by
  decide +kernel

def state478 : State := ⟨489473,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block477 : steps 16777215 512 state477 = state478 := by
  decide +kernel

def state479 : State := ⟨490497,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block478 : steps 16777215 512 state478 = state479 := by
  decide +kernel

def state480 : State := ⟨491521,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block479 : steps 16777215 512 state479 = state480 := by
  decide +kernel

def state481 : State := ⟨492545,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block480 : steps 16777215 512 state480 = state481 := by
  decide +kernel

def state482 : State := ⟨493569,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block481 : steps 16777215 512 state481 = state482 := by
  decide +kernel

def state483 : State := ⟨494593,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block482 : steps 16777215 512 state482 = state483 := by
  decide +kernel

def state484 : State := ⟨495617,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block483 : steps 16777215 512 state483 = state484 := by
  decide +kernel

def state485 : State := ⟨496641,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block484 : steps 16777215 512 state484 = state485 := by
  decide +kernel

def state486 : State := ⟨497665,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block485 : steps 16777215 512 state485 = state486 := by
  decide +kernel

def state487 : State := ⟨498689,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block486 : steps 16777215 512 state486 = state487 := by
  decide +kernel

def state488 : State := ⟨499713,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block487 : steps 16777215 512 state487 = state488 := by
  decide +kernel

def state489 : State := ⟨500737,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block488 : steps 16777215 512 state488 = state489 := by
  decide +kernel

def state490 : State := ⟨501761,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block489 : steps 16777215 512 state489 = state490 := by
  decide +kernel

def state491 : State := ⟨502785,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block490 : steps 16777215 512 state490 = state491 := by
  decide +kernel

def state492 : State := ⟨503809,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block491 : steps 16777215 512 state491 = state492 := by
  decide +kernel

def state493 : State := ⟨504833,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block492 : steps 16777215 512 state492 = state493 := by
  decide +kernel

def state494 : State := ⟨505857,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block493 : steps 16777215 512 state493 = state494 := by
  decide +kernel

def state495 : State := ⟨506881,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block494 : steps 16777215 512 state494 = state495 := by
  decide +kernel

def state496 : State := ⟨507905,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block495 : steps 16777215 512 state495 = state496 := by
  decide +kernel

def state497 : State := ⟨508929,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block496 : steps 16777215 512 state496 = state497 := by
  decide +kernel

def state498 : State := ⟨509953,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block497 : steps 16777215 512 state497 = state498 := by
  decide +kernel

def state499 : State := ⟨510977,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block498 : steps 16777215 512 state498 = state499 := by
  decide +kernel

def state500 : State := ⟨512001,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block499 : steps 16777215 512 state499 = state500 := by
  decide +kernel

def state501 : State := ⟨513025,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block500 : steps 16777215 512 state500 = state501 := by
  decide +kernel

def state502 : State := ⟨514049,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block501 : steps 16777215 512 state501 = state502 := by
  decide +kernel

def state503 : State := ⟨515073,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block502 : steps 16777215 512 state502 = state503 := by
  decide +kernel

def state504 : State := ⟨516097,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block503 : steps 16777215 512 state503 = state504 := by
  decide +kernel

def state505 : State := ⟨517121,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block504 : steps 16777215 512 state504 = state505 := by
  decide +kernel

def state506 : State := ⟨518145,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block505 : steps 16777215 512 state505 = state506 := by
  decide +kernel

def state507 : State := ⟨519169,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block506 : steps 16777215 512 state506 = state507 := by
  decide +kernel

def state508 : State := ⟨520193,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block507 : steps 16777215 512 state507 = state508 := by
  decide +kernel

def state509 : State := ⟨521217,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block508 : steps 16777215 512 state508 = state509 := by
  decide +kernel

def state510 : State := ⟨522241,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block509 : steps 16777215 512 state509 = state510 := by
  decide +kernel

def state511 : State := ⟨523265,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block510 : steps 16777215 512 state510 = state511 := by
  decide +kernel

def state512 : State := ⟨524289,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block511 : steps 16777215 512 state511 = state512 := by
  decide +kernel

def state513 : State := ⟨525313,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block512 : steps 16777215 512 state512 = state513 := by
  decide +kernel

def state514 : State := ⟨526337,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block513 : steps 16777215 512 state513 = state514 := by
  decide +kernel

def state515 : State := ⟨527361,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block514 : steps 16777215 512 state514 = state515 := by
  decide +kernel

def state516 : State := ⟨528385,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block515 : steps 16777215 512 state515 = state516 := by
  decide +kernel

def state517 : State := ⟨529409,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block516 : steps 16777215 512 state516 = state517 := by
  decide +kernel

def state518 : State := ⟨530433,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block517 : steps 16777215 512 state517 = state518 := by
  decide +kernel

def state519 : State := ⟨531457,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block518 : steps 16777215 512 state518 = state519 := by
  decide +kernel

def state520 : State := ⟨532481,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block519 : steps 16777215 512 state519 = state520 := by
  decide +kernel

def state521 : State := ⟨533505,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block520 : steps 16777215 512 state520 = state521 := by
  decide +kernel

def state522 : State := ⟨534529,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block521 : steps 16777215 512 state521 = state522 := by
  decide +kernel

def state523 : State := ⟨535553,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block522 : steps 16777215 512 state522 = state523 := by
  decide +kernel

def state524 : State := ⟨536577,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block523 : steps 16777215 512 state523 = state524 := by
  decide +kernel

def state525 : State := ⟨537601,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block524 : steps 16777215 512 state524 = state525 := by
  decide +kernel

def state526 : State := ⟨538625,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block525 : steps 16777215 512 state525 = state526 := by
  decide +kernel

def state527 : State := ⟨539649,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block526 : steps 16777215 512 state526 = state527 := by
  decide +kernel

def state528 : State := ⟨540673,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block527 : steps 16777215 512 state527 = state528 := by
  decide +kernel

def state529 : State := ⟨541697,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block528 : steps 16777215 512 state528 = state529 := by
  decide +kernel

def state530 : State := ⟨542721,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block529 : steps 16777215 512 state529 = state530 := by
  decide +kernel

def state531 : State := ⟨543745,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block530 : steps 16777215 512 state530 = state531 := by
  decide +kernel

def state532 : State := ⟨544769,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block531 : steps 16777215 512 state531 = state532 := by
  decide +kernel

def state533 : State := ⟨545793,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block532 : steps 16777215 512 state532 = state533 := by
  decide +kernel

def state534 : State := ⟨546817,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block533 : steps 16777215 512 state533 = state534 := by
  decide +kernel

def state535 : State := ⟨547841,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block534 : steps 16777215 512 state534 = state535 := by
  decide +kernel

def state536 : State := ⟨548865,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block535 : steps 16777215 512 state535 = state536 := by
  decide +kernel

def state537 : State := ⟨549889,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block536 : steps 16777215 512 state536 = state537 := by
  decide +kernel

def state538 : State := ⟨550913,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block537 : steps 16777215 512 state537 = state538 := by
  decide +kernel

def state539 : State := ⟨551937,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block538 : steps 16777215 512 state538 = state539 := by
  decide +kernel

def state540 : State := ⟨552961,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block539 : steps 16777215 512 state539 = state540 := by
  decide +kernel

def state541 : State := ⟨553985,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block540 : steps 16777215 512 state540 = state541 := by
  decide +kernel

def state542 : State := ⟨555009,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block541 : steps 16777215 512 state541 = state542 := by
  decide +kernel

def state543 : State := ⟨556033,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block542 : steps 16777215 512 state542 = state543 := by
  decide +kernel

def state544 : State := ⟨557057,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block543 : steps 16777215 512 state543 = state544 := by
  decide +kernel

def state545 : State := ⟨558081,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block544 : steps 16777215 512 state544 = state545 := by
  decide +kernel

def state546 : State := ⟨559105,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block545 : steps 16777215 512 state545 = state546 := by
  decide +kernel

def state547 : State := ⟨560129,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block546 : steps 16777215 512 state546 = state547 := by
  decide +kernel

def state548 : State := ⟨561153,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block547 : steps 16777215 512 state547 = state548 := by
  decide +kernel

def state549 : State := ⟨562177,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block548 : steps 16777215 512 state548 = state549 := by
  decide +kernel

def state550 : State := ⟨563201,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block549 : steps 16777215 512 state549 = state550 := by
  decide +kernel

def state551 : State := ⟨564225,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block550 : steps 16777215 512 state550 = state551 := by
  decide +kernel

def state552 : State := ⟨565249,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block551 : steps 16777215 512 state551 = state552 := by
  decide +kernel

def state553 : State := ⟨566273,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block552 : steps 16777215 512 state552 = state553 := by
  decide +kernel

def state554 : State := ⟨567297,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block553 : steps 16777215 512 state553 = state554 := by
  decide +kernel

def state555 : State := ⟨568321,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block554 : steps 16777215 512 state554 = state555 := by
  decide +kernel

def state556 : State := ⟨569345,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block555 : steps 16777215 512 state555 = state556 := by
  decide +kernel

def state557 : State := ⟨570369,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block556 : steps 16777215 512 state556 = state557 := by
  decide +kernel

def state558 : State := ⟨571393,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block557 : steps 16777215 512 state557 = state558 := by
  decide +kernel

def state559 : State := ⟨572417,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block558 : steps 16777215 512 state558 = state559 := by
  decide +kernel

def state560 : State := ⟨573441,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block559 : steps 16777215 512 state559 = state560 := by
  decide +kernel

def state561 : State := ⟨574465,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block560 : steps 16777215 512 state560 = state561 := by
  decide +kernel

def state562 : State := ⟨575489,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block561 : steps 16777215 512 state561 = state562 := by
  decide +kernel

def state563 : State := ⟨576513,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block562 : steps 16777215 512 state562 = state563 := by
  decide +kernel

def state564 : State := ⟨577537,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block563 : steps 16777215 512 state563 = state564 := by
  decide +kernel

def state565 : State := ⟨578561,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block564 : steps 16777215 512 state564 = state565 := by
  decide +kernel

def state566 : State := ⟨579585,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block565 : steps 16777215 512 state565 = state566 := by
  decide +kernel

def state567 : State := ⟨580609,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block566 : steps 16777215 512 state566 = state567 := by
  decide +kernel

def state568 : State := ⟨581633,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block567 : steps 16777215 512 state567 = state568 := by
  decide +kernel

def state569 : State := ⟨582657,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block568 : steps 16777215 512 state568 = state569 := by
  decide +kernel

def state570 : State := ⟨583681,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block569 : steps 16777215 512 state569 = state570 := by
  decide +kernel

def state571 : State := ⟨584705,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block570 : steps 16777215 512 state570 = state571 := by
  decide +kernel

def state572 : State := ⟨585729,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block571 : steps 16777215 512 state571 = state572 := by
  decide +kernel

def state573 : State := ⟨586753,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block572 : steps 16777215 512 state572 = state573 := by
  decide +kernel

def state574 : State := ⟨587777,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block573 : steps 16777215 512 state573 = state574 := by
  decide +kernel

def state575 : State := ⟨588801,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block574 : steps 16777215 512 state574 = state575 := by
  decide +kernel

def state576 : State := ⟨589825,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block575 : steps 16777215 512 state575 = state576 := by
  decide +kernel

def state577 : State := ⟨590849,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block576 : steps 16777215 512 state576 = state577 := by
  decide +kernel

def state578 : State := ⟨591873,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block577 : steps 16777215 512 state577 = state578 := by
  decide +kernel

def state579 : State := ⟨592897,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block578 : steps 16777215 512 state578 = state579 := by
  decide +kernel

def state580 : State := ⟨593921,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block579 : steps 16777215 512 state579 = state580 := by
  decide +kernel

def state581 : State := ⟨594945,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block580 : steps 16777215 512 state580 = state581 := by
  decide +kernel

def state582 : State := ⟨595969,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block581 : steps 16777215 512 state581 = state582 := by
  decide +kernel

def state583 : State := ⟨596993,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block582 : steps 16777215 512 state582 = state583 := by
  decide +kernel

def state584 : State := ⟨598017,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block583 : steps 16777215 512 state583 = state584 := by
  decide +kernel

def state585 : State := ⟨599041,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block584 : steps 16777215 512 state584 = state585 := by
  decide +kernel

def state586 : State := ⟨600065,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block585 : steps 16777215 512 state585 = state586 := by
  decide +kernel

def state587 : State := ⟨601089,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block586 : steps 16777215 512 state586 = state587 := by
  decide +kernel

def state588 : State := ⟨602113,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block587 : steps 16777215 512 state587 = state588 := by
  decide +kernel

def state589 : State := ⟨603137,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block588 : steps 16777215 512 state588 = state589 := by
  decide +kernel

def state590 : State := ⟨604161,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block589 : steps 16777215 512 state589 = state590 := by
  decide +kernel

def state591 : State := ⟨605185,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block590 : steps 16777215 512 state590 = state591 := by
  decide +kernel

def state592 : State := ⟨606209,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block591 : steps 16777215 512 state591 = state592 := by
  decide +kernel

def state593 : State := ⟨607233,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block592 : steps 16777215 512 state592 = state593 := by
  decide +kernel

def state594 : State := ⟨608257,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block593 : steps 16777215 512 state593 = state594 := by
  decide +kernel

def state595 : State := ⟨609281,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block594 : steps 16777215 512 state594 = state595 := by
  decide +kernel

def state596 : State := ⟨610305,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block595 : steps 16777215 512 state595 = state596 := by
  decide +kernel

def state597 : State := ⟨611329,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block596 : steps 16777215 512 state596 = state597 := by
  decide +kernel

def state598 : State := ⟨612353,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block597 : steps 16777215 512 state597 = state598 := by
  decide +kernel

def state599 : State := ⟨613377,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block598 : steps 16777215 512 state598 = state599 := by
  decide +kernel

def state600 : State := ⟨614401,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block599 : steps 16777215 512 state599 = state600 := by
  decide +kernel

def state601 : State := ⟨615425,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block600 : steps 16777215 512 state600 = state601 := by
  decide +kernel

def state602 : State := ⟨616449,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block601 : steps 16777215 512 state601 = state602 := by
  decide +kernel

def state603 : State := ⟨617473,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block602 : steps 16777215 512 state602 = state603 := by
  decide +kernel

def state604 : State := ⟨618497,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block603 : steps 16777215 512 state603 = state604 := by
  decide +kernel

def state605 : State := ⟨619521,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block604 : steps 16777215 512 state604 = state605 := by
  decide +kernel

def state606 : State := ⟨620545,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block605 : steps 16777215 512 state605 = state606 := by
  decide +kernel

def state607 : State := ⟨621569,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block606 : steps 16777215 512 state606 = state607 := by
  decide +kernel

def state608 : State := ⟨622593,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block607 : steps 16777215 512 state607 = state608 := by
  decide +kernel

def state609 : State := ⟨623617,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block608 : steps 16777215 512 state608 = state609 := by
  decide +kernel

def state610 : State := ⟨624641,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block609 : steps 16777215 512 state609 = state610 := by
  decide +kernel

def state611 : State := ⟨625665,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block610 : steps 16777215 512 state610 = state611 := by
  decide +kernel

def state612 : State := ⟨626689,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block611 : steps 16777215 512 state611 = state612 := by
  decide +kernel

def state613 : State := ⟨627713,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block612 : steps 16777215 512 state612 = state613 := by
  decide +kernel

def state614 : State := ⟨628737,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block613 : steps 16777215 512 state613 = state614 := by
  decide +kernel

def state615 : State := ⟨629761,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block614 : steps 16777215 512 state614 = state615 := by
  decide +kernel

def state616 : State := ⟨630785,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block615 : steps 16777215 512 state615 = state616 := by
  decide +kernel

def state617 : State := ⟨631809,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block616 : steps 16777215 512 state616 = state617 := by
  decide +kernel

def state618 : State := ⟨632833,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block617 : steps 16777215 512 state617 = state618 := by
  decide +kernel

def state619 : State := ⟨633857,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block618 : steps 16777215 512 state618 = state619 := by
  decide +kernel

def state620 : State := ⟨634881,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block619 : steps 16777215 512 state619 = state620 := by
  decide +kernel

def state621 : State := ⟨635905,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block620 : steps 16777215 512 state620 = state621 := by
  decide +kernel

def state622 : State := ⟨636929,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block621 : steps 16777215 512 state621 = state622 := by
  decide +kernel

def state623 : State := ⟨637953,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block622 : steps 16777215 512 state622 = state623 := by
  decide +kernel

def state624 : State := ⟨638977,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block623 : steps 16777215 512 state623 = state624 := by
  decide +kernel

def state625 : State := ⟨640001,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block624 : steps 16777215 512 state624 = state625 := by
  decide +kernel

def state626 : State := ⟨641025,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block625 : steps 16777215 512 state625 = state626 := by
  decide +kernel

def state627 : State := ⟨642049,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block626 : steps 16777215 512 state626 = state627 := by
  decide +kernel

def state628 : State := ⟨643073,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block627 : steps 16777215 512 state627 = state628 := by
  decide +kernel

def state629 : State := ⟨644097,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block628 : steps 16777215 512 state628 = state629 := by
  decide +kernel

def state630 : State := ⟨645121,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block629 : steps 16777215 512 state629 = state630 := by
  decide +kernel

def state631 : State := ⟨646145,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block630 : steps 16777215 512 state630 = state631 := by
  decide +kernel

def state632 : State := ⟨647169,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block631 : steps 16777215 512 state631 = state632 := by
  decide +kernel

def state633 : State := ⟨648193,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block632 : steps 16777215 512 state632 = state633 := by
  decide +kernel

def state634 : State := ⟨649217,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block633 : steps 16777215 512 state633 = state634 := by
  decide +kernel

def state635 : State := ⟨650241,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block634 : steps 16777215 512 state634 = state635 := by
  decide +kernel

def state636 : State := ⟨651265,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block635 : steps 16777215 512 state635 = state636 := by
  decide +kernel

def state637 : State := ⟨652289,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block636 : steps 16777215 512 state636 = state637 := by
  decide +kernel

def state638 : State := ⟨653313,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block637 : steps 16777215 512 state637 = state638 := by
  decide +kernel

def state639 : State := ⟨654337,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block638 : steps 16777215 512 state638 = state639 := by
  decide +kernel

def state640 : State := ⟨655361,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block639 : steps 16777215 512 state639 = state640 := by
  decide +kernel

def state641 : State := ⟨656385,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block640 : steps 16777215 512 state640 = state641 := by
  decide +kernel

def state642 : State := ⟨657409,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block641 : steps 16777215 512 state641 = state642 := by
  decide +kernel

def state643 : State := ⟨658433,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block642 : steps 16777215 512 state642 = state643 := by
  decide +kernel

def state644 : State := ⟨659457,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block643 : steps 16777215 512 state643 = state644 := by
  decide +kernel

def state645 : State := ⟨660481,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block644 : steps 16777215 512 state644 = state645 := by
  decide +kernel

def state646 : State := ⟨661505,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block645 : steps 16777215 512 state645 = state646 := by
  decide +kernel

def state647 : State := ⟨662529,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block646 : steps 16777215 512 state646 = state647 := by
  decide +kernel

def state648 : State := ⟨663553,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block647 : steps 16777215 512 state647 = state648 := by
  decide +kernel

def state649 : State := ⟨664577,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block648 : steps 16777215 512 state648 = state649 := by
  decide +kernel

def state650 : State := ⟨665601,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block649 : steps 16777215 512 state649 = state650 := by
  decide +kernel

def state651 : State := ⟨666625,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block650 : steps 16777215 512 state650 = state651 := by
  decide +kernel

def state652 : State := ⟨667649,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block651 : steps 16777215 512 state651 = state652 := by
  decide +kernel

def state653 : State := ⟨668673,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block652 : steps 16777215 512 state652 = state653 := by
  decide +kernel

def state654 : State := ⟨669697,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block653 : steps 16777215 512 state653 = state654 := by
  decide +kernel

def state655 : State := ⟨670721,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block654 : steps 16777215 512 state654 = state655 := by
  decide +kernel

def state656 : State := ⟨671745,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block655 : steps 16777215 512 state655 = state656 := by
  decide +kernel

def state657 : State := ⟨672769,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block656 : steps 16777215 512 state656 = state657 := by
  decide +kernel

def state658 : State := ⟨673793,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block657 : steps 16777215 512 state657 = state658 := by
  decide +kernel

def state659 : State := ⟨674817,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block658 : steps 16777215 512 state658 = state659 := by
  decide +kernel

def state660 : State := ⟨675841,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block659 : steps 16777215 512 state659 = state660 := by
  decide +kernel

def state661 : State := ⟨676865,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block660 : steps 16777215 512 state660 = state661 := by
  decide +kernel

def state662 : State := ⟨677889,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block661 : steps 16777215 512 state661 = state662 := by
  decide +kernel

def state663 : State := ⟨678913,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block662 : steps 16777215 512 state662 = state663 := by
  decide +kernel

def state664 : State := ⟨679937,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block663 : steps 16777215 512 state663 = state664 := by
  decide +kernel

def state665 : State := ⟨680961,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block664 : steps 16777215 512 state664 = state665 := by
  decide +kernel

def state666 : State := ⟨681985,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block665 : steps 16777215 512 state665 = state666 := by
  decide +kernel

def state667 : State := ⟨683009,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block666 : steps 16777215 512 state666 = state667 := by
  decide +kernel

def state668 : State := ⟨684033,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block667 : steps 16777215 512 state667 = state668 := by
  decide +kernel

def state669 : State := ⟨685057,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block668 : steps 16777215 512 state668 = state669 := by
  decide +kernel

def state670 : State := ⟨686081,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block669 : steps 16777215 512 state669 = state670 := by
  decide +kernel

def state671 : State := ⟨687105,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block670 : steps 16777215 512 state670 = state671 := by
  decide +kernel

def state672 : State := ⟨688129,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block671 : steps 16777215 512 state671 = state672 := by
  decide +kernel

def state673 : State := ⟨689153,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block672 : steps 16777215 512 state672 = state673 := by
  decide +kernel

def state674 : State := ⟨690177,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block673 : steps 16777215 512 state673 = state674 := by
  decide +kernel

def state675 : State := ⟨691201,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block674 : steps 16777215 512 state674 = state675 := by
  decide +kernel

def state676 : State := ⟨692225,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block675 : steps 16777215 512 state675 = state676 := by
  decide +kernel

def state677 : State := ⟨693249,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block676 : steps 16777215 512 state676 = state677 := by
  decide +kernel

def state678 : State := ⟨694273,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block677 : steps 16777215 512 state677 = state678 := by
  decide +kernel

def state679 : State := ⟨695297,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block678 : steps 16777215 512 state678 = state679 := by
  decide +kernel

def state680 : State := ⟨696321,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block679 : steps 16777215 512 state679 = state680 := by
  decide +kernel

def state681 : State := ⟨697345,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block680 : steps 16777215 512 state680 = state681 := by
  decide +kernel

def state682 : State := ⟨698369,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block681 : steps 16777215 512 state681 = state682 := by
  decide +kernel

def state683 : State := ⟨699393,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block682 : steps 16777215 512 state682 = state683 := by
  decide +kernel

def state684 : State := ⟨700417,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block683 : steps 16777215 512 state683 = state684 := by
  decide +kernel

def state685 : State := ⟨701441,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block684 : steps 16777215 512 state684 = state685 := by
  decide +kernel

def state686 : State := ⟨702465,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block685 : steps 16777215 512 state685 = state686 := by
  decide +kernel

def state687 : State := ⟨703489,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block686 : steps 16777215 512 state686 = state687 := by
  decide +kernel

def state688 : State := ⟨704513,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block687 : steps 16777215 512 state687 = state688 := by
  decide +kernel

def state689 : State := ⟨705537,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block688 : steps 16777215 512 state688 = state689 := by
  decide +kernel

def state690 : State := ⟨706561,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block689 : steps 16777215 512 state689 = state690 := by
  decide +kernel

def state691 : State := ⟨707585,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block690 : steps 16777215 512 state690 = state691 := by
  decide +kernel

def state692 : State := ⟨708609,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block691 : steps 16777215 512 state691 = state692 := by
  decide +kernel

def state693 : State := ⟨709633,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block692 : steps 16777215 512 state692 = state693 := by
  decide +kernel

def state694 : State := ⟨710657,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block693 : steps 16777215 512 state693 = state694 := by
  decide +kernel

def state695 : State := ⟨711681,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block694 : steps 16777215 512 state694 = state695 := by
  decide +kernel

def state696 : State := ⟨712705,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block695 : steps 16777215 512 state695 = state696 := by
  decide +kernel

def state697 : State := ⟨713729,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block696 : steps 16777215 512 state696 = state697 := by
  decide +kernel

def state698 : State := ⟨714753,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block697 : steps 16777215 512 state697 = state698 := by
  decide +kernel

def state699 : State := ⟨715777,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block698 : steps 16777215 512 state698 = state699 := by
  decide +kernel

def state700 : State := ⟨716801,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block699 : steps 16777215 512 state699 = state700 := by
  decide +kernel

def state701 : State := ⟨717825,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block700 : steps 16777215 512 state700 = state701 := by
  decide +kernel

def state702 : State := ⟨718849,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block701 : steps 16777215 512 state701 = state702 := by
  decide +kernel

def state703 : State := ⟨719873,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block702 : steps 16777215 512 state702 = state703 := by
  decide +kernel

def state704 : State := ⟨720897,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block703 : steps 16777215 512 state703 = state704 := by
  decide +kernel

def state705 : State := ⟨721921,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block704 : steps 16777215 512 state704 = state705 := by
  decide +kernel

def state706 : State := ⟨722945,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block705 : steps 16777215 512 state705 = state706 := by
  decide +kernel

def state707 : State := ⟨723969,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block706 : steps 16777215 512 state706 = state707 := by
  decide +kernel

def state708 : State := ⟨724993,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block707 : steps 16777215 512 state707 = state708 := by
  decide +kernel

def state709 : State := ⟨726017,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block708 : steps 16777215 512 state708 = state709 := by
  decide +kernel

def state710 : State := ⟨727041,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block709 : steps 16777215 512 state709 = state710 := by
  decide +kernel

def state711 : State := ⟨728065,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block710 : steps 16777215 512 state710 = state711 := by
  decide +kernel

def state712 : State := ⟨729089,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block711 : steps 16777215 512 state711 = state712 := by
  decide +kernel

def state713 : State := ⟨730113,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block712 : steps 16777215 512 state712 = state713 := by
  decide +kernel

def state714 : State := ⟨731137,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block713 : steps 16777215 512 state713 = state714 := by
  decide +kernel

def state715 : State := ⟨732161,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block714 : steps 16777215 512 state714 = state715 := by
  decide +kernel

def state716 : State := ⟨733185,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block715 : steps 16777215 512 state715 = state716 := by
  decide +kernel

def state717 : State := ⟨734209,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block716 : steps 16777215 512 state716 = state717 := by
  decide +kernel

def state718 : State := ⟨735233,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block717 : steps 16777215 512 state717 = state718 := by
  decide +kernel

def state719 : State := ⟨736257,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block718 : steps 16777215 512 state718 = state719 := by
  decide +kernel

def state720 : State := ⟨737281,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block719 : steps 16777215 512 state719 = state720 := by
  decide +kernel

def state721 : State := ⟨738305,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block720 : steps 16777215 512 state720 = state721 := by
  decide +kernel

def state722 : State := ⟨739329,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block721 : steps 16777215 512 state721 = state722 := by
  decide +kernel

def state723 : State := ⟨740353,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block722 : steps 16777215 512 state722 = state723 := by
  decide +kernel

def state724 : State := ⟨741377,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block723 : steps 16777215 512 state723 = state724 := by
  decide +kernel

def state725 : State := ⟨742401,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block724 : steps 16777215 512 state724 = state725 := by
  decide +kernel

def state726 : State := ⟨743425,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block725 : steps 16777215 512 state725 = state726 := by
  decide +kernel

def state727 : State := ⟨744449,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block726 : steps 16777215 512 state726 = state727 := by
  decide +kernel

def state728 : State := ⟨745473,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block727 : steps 16777215 512 state727 = state728 := by
  decide +kernel

def state729 : State := ⟨746497,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block728 : steps 16777215 512 state728 = state729 := by
  decide +kernel

def state730 : State := ⟨747521,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block729 : steps 16777215 512 state729 = state730 := by
  decide +kernel

def state731 : State := ⟨748545,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block730 : steps 16777215 512 state730 = state731 := by
  decide +kernel

def state732 : State := ⟨749569,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block731 : steps 16777215 512 state731 = state732 := by
  decide +kernel

def state733 : State := ⟨750593,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block732 : steps 16777215 512 state732 = state733 := by
  decide +kernel

def state734 : State := ⟨751617,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block733 : steps 16777215 512 state733 = state734 := by
  decide +kernel

def state735 : State := ⟨752641,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block734 : steps 16777215 512 state734 = state735 := by
  decide +kernel

def state736 : State := ⟨753665,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block735 : steps 16777215 512 state735 = state736 := by
  decide +kernel

def state737 : State := ⟨754689,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block736 : steps 16777215 512 state736 = state737 := by
  decide +kernel

def state738 : State := ⟨755713,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block737 : steps 16777215 512 state737 = state738 := by
  decide +kernel

def state739 : State := ⟨756737,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block738 : steps 16777215 512 state738 = state739 := by
  decide +kernel

def state740 : State := ⟨757761,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block739 : steps 16777215 512 state739 = state740 := by
  decide +kernel

def state741 : State := ⟨758785,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block740 : steps 16777215 512 state740 = state741 := by
  decide +kernel

def state742 : State := ⟨759809,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block741 : steps 16777215 512 state741 = state742 := by
  decide +kernel

def state743 : State := ⟨760833,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block742 : steps 16777215 512 state742 = state743 := by
  decide +kernel

def state744 : State := ⟨761857,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block743 : steps 16777215 512 state743 = state744 := by
  decide +kernel

def state745 : State := ⟨762881,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block744 : steps 16777215 512 state744 = state745 := by
  decide +kernel

def state746 : State := ⟨763905,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block745 : steps 16777215 512 state745 = state746 := by
  decide +kernel

def state747 : State := ⟨764929,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block746 : steps 16777215 512 state746 = state747 := by
  decide +kernel

def state748 : State := ⟨765953,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block747 : steps 16777215 512 state747 = state748 := by
  decide +kernel

def state749 : State := ⟨766977,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block748 : steps 16777215 512 state748 = state749 := by
  decide +kernel

def state750 : State := ⟨768001,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block749 : steps 16777215 512 state749 = state750 := by
  decide +kernel

def state751 : State := ⟨769025,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block750 : steps 16777215 512 state750 = state751 := by
  decide +kernel

def state752 : State := ⟨770049,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block751 : steps 16777215 512 state751 = state752 := by
  decide +kernel

def state753 : State := ⟨771073,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block752 : steps 16777215 512 state752 = state753 := by
  decide +kernel

def state754 : State := ⟨772097,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block753 : steps 16777215 512 state753 = state754 := by
  decide +kernel

def state755 : State := ⟨773121,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block754 : steps 16777215 512 state754 = state755 := by
  decide +kernel

def state756 : State := ⟨774145,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block755 : steps 16777215 512 state755 = state756 := by
  decide +kernel

def state757 : State := ⟨775169,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block756 : steps 16777215 512 state756 = state757 := by
  decide +kernel

def state758 : State := ⟨776193,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block757 : steps 16777215 512 state757 = state758 := by
  decide +kernel

def state759 : State := ⟨777217,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block758 : steps 16777215 512 state758 = state759 := by
  decide +kernel

def state760 : State := ⟨778241,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block759 : steps 16777215 512 state759 = state760 := by
  decide +kernel

def state761 : State := ⟨779265,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block760 : steps 16777215 512 state760 = state761 := by
  decide +kernel

def state762 : State := ⟨780289,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block761 : steps 16777215 512 state761 = state762 := by
  decide +kernel

def state763 : State := ⟨781313,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block762 : steps 16777215 512 state762 = state763 := by
  decide +kernel

def state764 : State := ⟨782337,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block763 : steps 16777215 512 state763 = state764 := by
  decide +kernel

def state765 : State := ⟨783361,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block764 : steps 16777215 512 state764 = state765 := by
  decide +kernel

def state766 : State := ⟨784385,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block765 : steps 16777215 512 state765 = state766 := by
  decide +kernel

def state767 : State := ⟨785409,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block766 : steps 16777215 512 state766 = state767 := by
  decide +kernel

def state768 : State := ⟨786433,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block767 : steps 16777215 512 state767 = state768 := by
  decide +kernel

def state769 : State := ⟨787457,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block768 : steps 16777215 512 state768 = state769 := by
  decide +kernel

def state770 : State := ⟨788481,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block769 : steps 16777215 512 state769 = state770 := by
  decide +kernel

def state771 : State := ⟨789505,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block770 : steps 16777215 512 state770 = state771 := by
  decide +kernel

def state772 : State := ⟨790529,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block771 : steps 16777215 512 state771 = state772 := by
  decide +kernel

def state773 : State := ⟨791553,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block772 : steps 16777215 512 state772 = state773 := by
  decide +kernel

def state774 : State := ⟨792577,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block773 : steps 16777215 512 state773 = state774 := by
  decide +kernel

def state775 : State := ⟨793601,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block774 : steps 16777215 512 state774 = state775 := by
  decide +kernel

def state776 : State := ⟨794625,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block775 : steps 16777215 512 state775 = state776 := by
  decide +kernel

def state777 : State := ⟨795649,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block776 : steps 16777215 512 state776 = state777 := by
  decide +kernel

def state778 : State := ⟨796673,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block777 : steps 16777215 512 state777 = state778 := by
  decide +kernel

def state779 : State := ⟨797697,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block778 : steps 16777215 512 state778 = state779 := by
  decide +kernel

def state780 : State := ⟨798721,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block779 : steps 16777215 512 state779 = state780 := by
  decide +kernel

def state781 : State := ⟨799745,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block780 : steps 16777215 512 state780 = state781 := by
  decide +kernel

def state782 : State := ⟨800769,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block781 : steps 16777215 512 state781 = state782 := by
  decide +kernel

def state783 : State := ⟨801793,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block782 : steps 16777215 512 state782 = state783 := by
  decide +kernel

def state784 : State := ⟨802817,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block783 : steps 16777215 512 state783 = state784 := by
  decide +kernel

def state785 : State := ⟨803841,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block784 : steps 16777215 512 state784 = state785 := by
  decide +kernel

def state786 : State := ⟨804865,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block785 : steps 16777215 512 state785 = state786 := by
  decide +kernel

def state787 : State := ⟨805889,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block786 : steps 16777215 512 state786 = state787 := by
  decide +kernel

def state788 : State := ⟨806913,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block787 : steps 16777215 512 state787 = state788 := by
  decide +kernel

def state789 : State := ⟨807937,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block788 : steps 16777215 512 state788 = state789 := by
  decide +kernel

def state790 : State := ⟨808961,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block789 : steps 16777215 512 state789 = state790 := by
  decide +kernel

def state791 : State := ⟨809985,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block790 : steps 16777215 512 state790 = state791 := by
  decide +kernel

def state792 : State := ⟨811009,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block791 : steps 16777215 512 state791 = state792 := by
  decide +kernel

def state793 : State := ⟨812033,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block792 : steps 16777215 512 state792 = state793 := by
  decide +kernel

def state794 : State := ⟨813057,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block793 : steps 16777215 512 state793 = state794 := by
  decide +kernel

def state795 : State := ⟨814081,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block794 : steps 16777215 512 state794 = state795 := by
  decide +kernel

def state796 : State := ⟨815105,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block795 : steps 16777215 512 state795 = state796 := by
  decide +kernel

def state797 : State := ⟨816129,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block796 : steps 16777215 512 state796 = state797 := by
  decide +kernel

def state798 : State := ⟨817153,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block797 : steps 16777215 512 state797 = state798 := by
  decide +kernel

def state799 : State := ⟨818177,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block798 : steps 16777215 512 state798 = state799 := by
  decide +kernel

def state800 : State := ⟨819201,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block799 : steps 16777215 512 state799 = state800 := by
  decide +kernel

def state801 : State := ⟨820225,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block800 : steps 16777215 512 state800 = state801 := by
  decide +kernel

def state802 : State := ⟨821249,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block801 : steps 16777215 512 state801 = state802 := by
  decide +kernel

def state803 : State := ⟨822273,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block802 : steps 16777215 512 state802 = state803 := by
  decide +kernel

def state804 : State := ⟨823297,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block803 : steps 16777215 512 state803 = state804 := by
  decide +kernel

def state805 : State := ⟨824321,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block804 : steps 16777215 512 state804 = state805 := by
  decide +kernel

def state806 : State := ⟨825345,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block805 : steps 16777215 512 state805 = state806 := by
  decide +kernel

def state807 : State := ⟨826369,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block806 : steps 16777215 512 state806 = state807 := by
  decide +kernel

def state808 : State := ⟨827393,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block807 : steps 16777215 512 state807 = state808 := by
  decide +kernel

def state809 : State := ⟨828417,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block808 : steps 16777215 512 state808 = state809 := by
  decide +kernel

def state810 : State := ⟨829441,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block809 : steps 16777215 512 state809 = state810 := by
  decide +kernel

def state811 : State := ⟨830465,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block810 : steps 16777215 512 state810 = state811 := by
  decide +kernel

def state812 : State := ⟨831489,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block811 : steps 16777215 512 state811 = state812 := by
  decide +kernel

def state813 : State := ⟨832513,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block812 : steps 16777215 512 state812 = state813 := by
  decide +kernel

def state814 : State := ⟨833537,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block813 : steps 16777215 512 state813 = state814 := by
  decide +kernel

def state815 : State := ⟨834561,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block814 : steps 16777215 512 state814 = state815 := by
  decide +kernel

def state816 : State := ⟨835585,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block815 : steps 16777215 512 state815 = state816 := by
  decide +kernel

def state817 : State := ⟨836609,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block816 : steps 16777215 512 state816 = state817 := by
  decide +kernel

def state818 : State := ⟨837633,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block817 : steps 16777215 512 state817 = state818 := by
  decide +kernel

def state819 : State := ⟨838657,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block818 : steps 16777215 512 state818 = state819 := by
  decide +kernel

def state820 : State := ⟨839681,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block819 : steps 16777215 512 state819 = state820 := by
  decide +kernel

def state821 : State := ⟨840705,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block820 : steps 16777215 512 state820 = state821 := by
  decide +kernel

def state822 : State := ⟨841729,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block821 : steps 16777215 512 state821 = state822 := by
  decide +kernel

def state823 : State := ⟨842753,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block822 : steps 16777215 512 state822 = state823 := by
  decide +kernel

def state824 : State := ⟨843777,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block823 : steps 16777215 512 state823 = state824 := by
  decide +kernel

def state825 : State := ⟨844801,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block824 : steps 16777215 512 state824 = state825 := by
  decide +kernel

def state826 : State := ⟨845825,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block825 : steps 16777215 512 state825 = state826 := by
  decide +kernel

def state827 : State := ⟨846849,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block826 : steps 16777215 512 state826 = state827 := by
  decide +kernel

def state828 : State := ⟨847873,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block827 : steps 16777215 512 state827 = state828 := by
  decide +kernel

def state829 : State := ⟨848897,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block828 : steps 16777215 512 state828 = state829 := by
  decide +kernel

def state830 : State := ⟨849921,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block829 : steps 16777215 512 state829 = state830 := by
  decide +kernel

def state831 : State := ⟨850945,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block830 : steps 16777215 512 state830 = state831 := by
  decide +kernel

def state832 : State := ⟨851969,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block831 : steps 16777215 512 state831 = state832 := by
  decide +kernel

def state833 : State := ⟨852993,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block832 : steps 16777215 512 state832 = state833 := by
  decide +kernel

def state834 : State := ⟨854017,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block833 : steps 16777215 512 state833 = state834 := by
  decide +kernel

def state835 : State := ⟨855041,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block834 : steps 16777215 512 state834 = state835 := by
  decide +kernel

def state836 : State := ⟨856065,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block835 : steps 16777215 512 state835 = state836 := by
  decide +kernel

def state837 : State := ⟨857089,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block836 : steps 16777215 512 state836 = state837 := by
  decide +kernel

def state838 : State := ⟨858113,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block837 : steps 16777215 512 state837 = state838 := by
  decide +kernel

def state839 : State := ⟨859137,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block838 : steps 16777215 512 state838 = state839 := by
  decide +kernel

def state840 : State := ⟨860161,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block839 : steps 16777215 512 state839 = state840 := by
  decide +kernel

def state841 : State := ⟨861185,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block840 : steps 16777215 512 state840 = state841 := by
  decide +kernel

def state842 : State := ⟨862209,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block841 : steps 16777215 512 state841 = state842 := by
  decide +kernel

def state843 : State := ⟨863233,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block842 : steps 16777215 512 state842 = state843 := by
  decide +kernel

def state844 : State := ⟨864257,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block843 : steps 16777215 512 state843 = state844 := by
  decide +kernel

def state845 : State := ⟨865281,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block844 : steps 16777215 512 state844 = state845 := by
  decide +kernel

def state846 : State := ⟨866305,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block845 : steps 16777215 512 state845 = state846 := by
  decide +kernel

def state847 : State := ⟨867329,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block846 : steps 16777215 512 state846 = state847 := by
  decide +kernel

def state848 : State := ⟨868353,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block847 : steps 16777215 512 state847 = state848 := by
  decide +kernel

def state849 : State := ⟨869377,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block848 : steps 16777215 512 state848 = state849 := by
  decide +kernel

def state850 : State := ⟨870401,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block849 : steps 16777215 512 state849 = state850 := by
  decide +kernel

def state851 : State := ⟨871425,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block850 : steps 16777215 512 state850 = state851 := by
  decide +kernel

def state852 : State := ⟨872449,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block851 : steps 16777215 512 state851 = state852 := by
  decide +kernel

def state853 : State := ⟨873473,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block852 : steps 16777215 512 state852 = state853 := by
  decide +kernel

def state854 : State := ⟨874497,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block853 : steps 16777215 512 state853 = state854 := by
  decide +kernel

def state855 : State := ⟨875521,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block854 : steps 16777215 512 state854 = state855 := by
  decide +kernel

def state856 : State := ⟨876545,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block855 : steps 16777215 512 state855 = state856 := by
  decide +kernel

def state857 : State := ⟨877569,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block856 : steps 16777215 512 state856 = state857 := by
  decide +kernel

def state858 : State := ⟨878593,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block857 : steps 16777215 512 state857 = state858 := by
  decide +kernel

def state859 : State := ⟨879617,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block858 : steps 16777215 512 state858 = state859 := by
  decide +kernel

def state860 : State := ⟨880641,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block859 : steps 16777215 512 state859 = state860 := by
  decide +kernel

def state861 : State := ⟨881665,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block860 : steps 16777215 512 state860 = state861 := by
  decide +kernel

def state862 : State := ⟨882689,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block861 : steps 16777215 512 state861 = state862 := by
  decide +kernel

def state863 : State := ⟨883713,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block862 : steps 16777215 512 state862 = state863 := by
  decide +kernel

def state864 : State := ⟨884737,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block863 : steps 16777215 512 state863 = state864 := by
  decide +kernel

def state865 : State := ⟨885761,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block864 : steps 16777215 512 state864 = state865 := by
  decide +kernel

def state866 : State := ⟨886785,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block865 : steps 16777215 512 state865 = state866 := by
  decide +kernel

def state867 : State := ⟨887809,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block866 : steps 16777215 512 state866 = state867 := by
  decide +kernel

def state868 : State := ⟨888833,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block867 : steps 16777215 512 state867 = state868 := by
  decide +kernel

def state869 : State := ⟨889857,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block868 : steps 16777215 512 state868 = state869 := by
  decide +kernel

def state870 : State := ⟨890881,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block869 : steps 16777215 512 state869 = state870 := by
  decide +kernel

def state871 : State := ⟨891905,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block870 : steps 16777215 512 state870 = state871 := by
  decide +kernel

def state872 : State := ⟨892929,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block871 : steps 16777215 512 state871 = state872 := by
  decide +kernel

def state873 : State := ⟨893953,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block872 : steps 16777215 512 state872 = state873 := by
  decide +kernel

def state874 : State := ⟨894977,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block873 : steps 16777215 512 state873 = state874 := by
  decide +kernel

def state875 : State := ⟨896001,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block874 : steps 16777215 512 state874 = state875 := by
  decide +kernel

def state876 : State := ⟨897025,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block875 : steps 16777215 512 state875 = state876 := by
  decide +kernel

def state877 : State := ⟨898049,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block876 : steps 16777215 512 state876 = state877 := by
  decide +kernel

def state878 : State := ⟨899073,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block877 : steps 16777215 512 state877 = state878 := by
  decide +kernel

def state879 : State := ⟨900097,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block878 : steps 16777215 512 state878 = state879 := by
  decide +kernel

def state880 : State := ⟨901121,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block879 : steps 16777215 512 state879 = state880 := by
  decide +kernel

def state881 : State := ⟨902145,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block880 : steps 16777215 512 state880 = state881 := by
  decide +kernel

def state882 : State := ⟨903169,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block881 : steps 16777215 512 state881 = state882 := by
  decide +kernel

def state883 : State := ⟨904193,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block882 : steps 16777215 512 state882 = state883 := by
  decide +kernel

def state884 : State := ⟨905217,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block883 : steps 16777215 512 state883 = state884 := by
  decide +kernel

def state885 : State := ⟨906241,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block884 : steps 16777215 512 state884 = state885 := by
  decide +kernel

def state886 : State := ⟨907265,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block885 : steps 16777215 512 state885 = state886 := by
  decide +kernel

def state887 : State := ⟨908289,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block886 : steps 16777215 512 state886 = state887 := by
  decide +kernel

def state888 : State := ⟨909313,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block887 : steps 16777215 512 state887 = state888 := by
  decide +kernel

def state889 : State := ⟨910337,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block888 : steps 16777215 512 state888 = state889 := by
  decide +kernel

def state890 : State := ⟨911361,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block889 : steps 16777215 512 state889 = state890 := by
  decide +kernel

def state891 : State := ⟨912385,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block890 : steps 16777215 512 state890 = state891 := by
  decide +kernel

def state892 : State := ⟨913409,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block891 : steps 16777215 512 state891 = state892 := by
  decide +kernel

def state893 : State := ⟨914433,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block892 : steps 16777215 512 state892 = state893 := by
  decide +kernel

def state894 : State := ⟨915457,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block893 : steps 16777215 512 state893 = state894 := by
  decide +kernel

def state895 : State := ⟨916481,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block894 : steps 16777215 512 state894 = state895 := by
  decide +kernel

def state896 : State := ⟨917505,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block895 : steps 16777215 512 state895 = state896 := by
  decide +kernel

def state897 : State := ⟨918529,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block896 : steps 16777215 512 state896 = state897 := by
  decide +kernel

def state898 : State := ⟨919553,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block897 : steps 16777215 512 state897 = state898 := by
  decide +kernel

def state899 : State := ⟨920577,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block898 : steps 16777215 512 state898 = state899 := by
  decide +kernel

def state900 : State := ⟨921601,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block899 : steps 16777215 512 state899 = state900 := by
  decide +kernel

def state901 : State := ⟨922625,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block900 : steps 16777215 512 state900 = state901 := by
  decide +kernel

def state902 : State := ⟨923649,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block901 : steps 16777215 512 state901 = state902 := by
  decide +kernel

def state903 : State := ⟨924673,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block902 : steps 16777215 512 state902 = state903 := by
  decide +kernel

def state904 : State := ⟨925697,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block903 : steps 16777215 512 state903 = state904 := by
  decide +kernel

def state905 : State := ⟨926721,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block904 : steps 16777215 512 state904 = state905 := by
  decide +kernel

def state906 : State := ⟨927745,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block905 : steps 16777215 512 state905 = state906 := by
  decide +kernel

def state907 : State := ⟨928769,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block906 : steps 16777215 512 state906 = state907 := by
  decide +kernel

def state908 : State := ⟨929793,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block907 : steps 16777215 512 state907 = state908 := by
  decide +kernel

def state909 : State := ⟨930817,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block908 : steps 16777215 512 state908 = state909 := by
  decide +kernel

def state910 : State := ⟨931841,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block909 : steps 16777215 512 state909 = state910 := by
  decide +kernel

def state911 : State := ⟨932865,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block910 : steps 16777215 512 state910 = state911 := by
  decide +kernel

def state912 : State := ⟨933889,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block911 : steps 16777215 512 state911 = state912 := by
  decide +kernel

def state913 : State := ⟨934913,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block912 : steps 16777215 512 state912 = state913 := by
  decide +kernel

def state914 : State := ⟨935937,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block913 : steps 16777215 512 state913 = state914 := by
  decide +kernel

def state915 : State := ⟨936961,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block914 : steps 16777215 512 state914 = state915 := by
  decide +kernel

def state916 : State := ⟨937985,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block915 : steps 16777215 512 state915 = state916 := by
  decide +kernel

def state917 : State := ⟨939009,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block916 : steps 16777215 512 state916 = state917 := by
  decide +kernel

def state918 : State := ⟨940033,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block917 : steps 16777215 512 state917 = state918 := by
  decide +kernel

def state919 : State := ⟨941057,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block918 : steps 16777215 512 state918 = state919 := by
  decide +kernel

def state920 : State := ⟨942081,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block919 : steps 16777215 512 state919 = state920 := by
  decide +kernel

def state921 : State := ⟨943105,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block920 : steps 16777215 512 state920 = state921 := by
  decide +kernel

def state922 : State := ⟨944129,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block921 : steps 16777215 512 state921 = state922 := by
  decide +kernel

def state923 : State := ⟨945153,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block922 : steps 16777215 512 state922 = state923 := by
  decide +kernel

def state924 : State := ⟨946177,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block923 : steps 16777215 512 state923 = state924 := by
  decide +kernel

def state925 : State := ⟨947201,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block924 : steps 16777215 512 state924 = state925 := by
  decide +kernel

def state926 : State := ⟨948225,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block925 : steps 16777215 512 state925 = state926 := by
  decide +kernel

def state927 : State := ⟨949249,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block926 : steps 16777215 512 state926 = state927 := by
  decide +kernel

def state928 : State := ⟨950273,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block927 : steps 16777215 512 state927 = state928 := by
  decide +kernel

def state929 : State := ⟨951297,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block928 : steps 16777215 512 state928 = state929 := by
  decide +kernel

def state930 : State := ⟨952321,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block929 : steps 16777215 512 state929 = state930 := by
  decide +kernel

def state931 : State := ⟨953345,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block930 : steps 16777215 512 state930 = state931 := by
  decide +kernel

def state932 : State := ⟨954369,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block931 : steps 16777215 512 state931 = state932 := by
  decide +kernel

def state933 : State := ⟨955393,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block932 : steps 16777215 512 state932 = state933 := by
  decide +kernel

def state934 : State := ⟨956417,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block933 : steps 16777215 512 state933 = state934 := by
  decide +kernel

def state935 : State := ⟨957441,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block934 : steps 16777215 512 state934 = state935 := by
  decide +kernel

def state936 : State := ⟨958465,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block935 : steps 16777215 512 state935 = state936 := by
  decide +kernel

def state937 : State := ⟨959489,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block936 : steps 16777215 512 state936 = state937 := by
  decide +kernel

def state938 : State := ⟨960513,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block937 : steps 16777215 512 state937 = state938 := by
  decide +kernel

def state939 : State := ⟨961537,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block938 : steps 16777215 512 state938 = state939 := by
  decide +kernel

def state940 : State := ⟨962561,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block939 : steps 16777215 512 state939 = state940 := by
  decide +kernel

def state941 : State := ⟨963585,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block940 : steps 16777215 512 state940 = state941 := by
  decide +kernel

def state942 : State := ⟨964609,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block941 : steps 16777215 512 state941 = state942 := by
  decide +kernel

def state943 : State := ⟨965633,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block942 : steps 16777215 512 state942 = state943 := by
  decide +kernel

def state944 : State := ⟨966657,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block943 : steps 16777215 512 state943 = state944 := by
  decide +kernel

def state945 : State := ⟨967681,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block944 : steps 16777215 512 state944 = state945 := by
  decide +kernel

def state946 : State := ⟨968705,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block945 : steps 16777215 512 state945 = state946 := by
  decide +kernel

def state947 : State := ⟨969729,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block946 : steps 16777215 512 state946 = state947 := by
  decide +kernel

def state948 : State := ⟨970753,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block947 : steps 16777215 512 state947 = state948 := by
  decide +kernel

def state949 : State := ⟨971777,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block948 : steps 16777215 512 state948 = state949 := by
  decide +kernel

def state950 : State := ⟨972801,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block949 : steps 16777215 512 state949 = state950 := by
  decide +kernel

def state951 : State := ⟨973825,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block950 : steps 16777215 512 state950 = state951 := by
  decide +kernel

def state952 : State := ⟨974849,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block951 : steps 16777215 512 state951 = state952 := by
  decide +kernel

def state953 : State := ⟨975873,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block952 : steps 16777215 512 state952 = state953 := by
  decide +kernel

def state954 : State := ⟨976897,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block953 : steps 16777215 512 state953 = state954 := by
  decide +kernel

def state955 : State := ⟨977921,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block954 : steps 16777215 512 state954 = state955 := by
  decide +kernel

def state956 : State := ⟨978945,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block955 : steps 16777215 512 state955 = state956 := by
  decide +kernel

def state957 : State := ⟨979969,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block956 : steps 16777215 512 state956 = state957 := by
  decide +kernel

def state958 : State := ⟨980993,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block957 : steps 16777215 512 state957 = state958 := by
  decide +kernel

def state959 : State := ⟨982017,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block958 : steps 16777215 512 state958 = state959 := by
  decide +kernel

def state960 : State := ⟨983041,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block959 : steps 16777215 512 state959 = state960 := by
  decide +kernel

def state961 : State := ⟨984065,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block960 : steps 16777215 512 state960 = state961 := by
  decide +kernel

def state962 : State := ⟨985089,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block961 : steps 16777215 512 state961 = state962 := by
  decide +kernel

def state963 : State := ⟨986113,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block962 : steps 16777215 512 state962 = state963 := by
  decide +kernel

def state964 : State := ⟨987137,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block963 : steps 16777215 512 state963 = state964 := by
  decide +kernel

def state965 : State := ⟨988161,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block964 : steps 16777215 512 state964 = state965 := by
  decide +kernel

def state966 : State := ⟨989185,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block965 : steps 16777215 512 state965 = state966 := by
  decide +kernel

def state967 : State := ⟨990209,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block966 : steps 16777215 512 state966 = state967 := by
  decide +kernel

def state968 : State := ⟨991233,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block967 : steps 16777215 512 state967 = state968 := by
  decide +kernel

def state969 : State := ⟨992257,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block968 : steps 16777215 512 state968 = state969 := by
  decide +kernel

def state970 : State := ⟨993281,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block969 : steps 16777215 512 state969 = state970 := by
  decide +kernel

def state971 : State := ⟨994305,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block970 : steps 16777215 512 state970 = state971 := by
  decide +kernel

def state972 : State := ⟨995329,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block971 : steps 16777215 512 state971 = state972 := by
  decide +kernel

def state973 : State := ⟨996353,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block972 : steps 16777215 512 state972 = state973 := by
  decide +kernel

def state974 : State := ⟨997377,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block973 : steps 16777215 512 state973 = state974 := by
  decide +kernel

def state975 : State := ⟨998401,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block974 : steps 16777215 512 state974 = state975 := by
  decide +kernel

def state976 : State := ⟨999425,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block975 : steps 16777215 512 state975 = state976 := by
  decide +kernel

def state977 : State := ⟨1000449,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block976 : steps 16777215 512 state976 = state977 := by
  decide +kernel

def state978 : State := ⟨1001473,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block977 : steps 16777215 512 state977 = state978 := by
  decide +kernel

def state979 : State := ⟨1002497,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block978 : steps 16777215 512 state978 = state979 := by
  decide +kernel

def state980 : State := ⟨1003521,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block979 : steps 16777215 512 state979 = state980 := by
  decide +kernel

def state981 : State := ⟨1004545,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block980 : steps 16777215 512 state980 = state981 := by
  decide +kernel

def state982 : State := ⟨1005569,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block981 : steps 16777215 512 state981 = state982 := by
  decide +kernel

def state983 : State := ⟨1006593,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block982 : steps 16777215 512 state982 = state983 := by
  decide +kernel

def state984 : State := ⟨1007617,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block983 : steps 16777215 512 state983 = state984 := by
  decide +kernel

def state985 : State := ⟨1008641,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block984 : steps 16777215 512 state984 = state985 := by
  decide +kernel

def state986 : State := ⟨1009665,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block985 : steps 16777215 512 state985 = state986 := by
  decide +kernel

def state987 : State := ⟨1010689,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block986 : steps 16777215 512 state986 = state987 := by
  decide +kernel

def state988 : State := ⟨1011713,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block987 : steps 16777215 512 state987 = state988 := by
  decide +kernel

def state989 : State := ⟨1012737,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block988 : steps 16777215 512 state988 = state989 := by
  decide +kernel

def state990 : State := ⟨1013761,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block989 : steps 16777215 512 state989 = state990 := by
  decide +kernel

def state991 : State := ⟨1014785,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block990 : steps 16777215 512 state990 = state991 := by
  decide +kernel

def state992 : State := ⟨1015809,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block991 : steps 16777215 512 state991 = state992 := by
  decide +kernel

def state993 : State := ⟨1016833,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block992 : steps 16777215 512 state992 = state993 := by
  decide +kernel

def state994 : State := ⟨1017857,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block993 : steps 16777215 512 state993 = state994 := by
  decide +kernel

def state995 : State := ⟨1018881,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block994 : steps 16777215 512 state994 = state995 := by
  decide +kernel

def state996 : State := ⟨1019905,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block995 : steps 16777215 512 state995 = state996 := by
  decide +kernel

def state997 : State := ⟨1020929,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block996 : steps 16777215 512 state996 = state997 := by
  decide +kernel

def state998 : State := ⟨1021953,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block997 : steps 16777215 512 state997 = state998 := by
  decide +kernel

def state999 : State := ⟨1022977,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block998 : steps 16777215 512 state998 = state999 := by
  decide +kernel

def state1000 : State := ⟨1024001,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block999 : steps 16777215 512 state999 = state1000 := by
  decide +kernel

def state1001 : State := ⟨1025025,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1000 : steps 16777215 512 state1000 = state1001 := by
  decide +kernel

def state1002 : State := ⟨1026049,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1001 : steps 16777215 512 state1001 = state1002 := by
  decide +kernel

def state1003 : State := ⟨1027073,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1002 : steps 16777215 512 state1002 = state1003 := by
  decide +kernel

def state1004 : State := ⟨1028097,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1003 : steps 16777215 512 state1003 = state1004 := by
  decide +kernel

def state1005 : State := ⟨1029121,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1004 : steps 16777215 512 state1004 = state1005 := by
  decide +kernel

def state1006 : State := ⟨1030145,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1005 : steps 16777215 512 state1005 = state1006 := by
  decide +kernel

def state1007 : State := ⟨1031169,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1006 : steps 16777215 512 state1006 = state1007 := by
  decide +kernel

def state1008 : State := ⟨1032193,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1007 : steps 16777215 512 state1007 = state1008 := by
  decide +kernel

def state1009 : State := ⟨1033217,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1008 : steps 16777215 512 state1008 = state1009 := by
  decide +kernel

def state1010 : State := ⟨1034241,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1009 : steps 16777215 512 state1009 = state1010 := by
  decide +kernel

def state1011 : State := ⟨1035265,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1010 : steps 16777215 512 state1010 = state1011 := by
  decide +kernel

def state1012 : State := ⟨1036289,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1011 : steps 16777215 512 state1011 = state1012 := by
  decide +kernel

def state1013 : State := ⟨1037313,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1012 : steps 16777215 512 state1012 = state1013 := by
  decide +kernel

def state1014 : State := ⟨1038337,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1013 : steps 16777215 512 state1013 = state1014 := by
  decide +kernel

def state1015 : State := ⟨1039361,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1014 : steps 16777215 512 state1014 = state1015 := by
  decide +kernel

def state1016 : State := ⟨1040385,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1015 : steps 16777215 512 state1015 = state1016 := by
  decide +kernel

def state1017 : State := ⟨1041409,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1016 : steps 16777215 512 state1016 = state1017 := by
  decide +kernel

def state1018 : State := ⟨1042433,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1017 : steps 16777215 512 state1017 = state1018 := by
  decide +kernel

def state1019 : State := ⟨1043457,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1018 : steps 16777215 512 state1018 = state1019 := by
  decide +kernel

def state1020 : State := ⟨1044481,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1019 : steps 16777215 512 state1019 = state1020 := by
  decide +kernel

def state1021 : State := ⟨1045505,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1020 : steps 16777215 512 state1020 = state1021 := by
  decide +kernel

def state1022 : State := ⟨1046529,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1021 : steps 16777215 512 state1021 = state1022 := by
  decide +kernel

def state1023 : State := ⟨1047553,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1022 : steps 16777215 512 state1022 = state1023 := by
  decide +kernel

def state1024 : State := ⟨1048577,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1023 : steps 16777215 512 state1023 = state1024 := by
  decide +kernel

def state1025 : State := ⟨1049601,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1024 : steps 16777215 512 state1024 = state1025 := by
  decide +kernel

def state1026 : State := ⟨1050625,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1025 : steps 16777215 512 state1025 = state1026 := by
  decide +kernel

def state1027 : State := ⟨1051649,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1026 : steps 16777215 512 state1026 = state1027 := by
  decide +kernel

def state1028 : State := ⟨1052673,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1027 : steps 16777215 512 state1027 = state1028 := by
  decide +kernel

def state1029 : State := ⟨1053697,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1028 : steps 16777215 512 state1028 = state1029 := by
  decide +kernel

def state1030 : State := ⟨1054721,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1029 : steps 16777215 512 state1029 = state1030 := by
  decide +kernel

def state1031 : State := ⟨1055745,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1030 : steps 16777215 512 state1030 = state1031 := by
  decide +kernel

def state1032 : State := ⟨1056769,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1031 : steps 16777215 512 state1031 = state1032 := by
  decide +kernel

def state1033 : State := ⟨1057793,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1032 : steps 16777215 512 state1032 = state1033 := by
  decide +kernel

def state1034 : State := ⟨1058817,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1033 : steps 16777215 512 state1033 = state1034 := by
  decide +kernel

def state1035 : State := ⟨1059841,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1034 : steps 16777215 512 state1034 = state1035 := by
  decide +kernel

def state1036 : State := ⟨1060865,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1035 : steps 16777215 512 state1035 = state1036 := by
  decide +kernel

def state1037 : State := ⟨1061889,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1036 : steps 16777215 512 state1036 = state1037 := by
  decide +kernel

def state1038 : State := ⟨1062913,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1037 : steps 16777215 512 state1037 = state1038 := by
  decide +kernel

def state1039 : State := ⟨1063937,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1038 : steps 16777215 512 state1038 = state1039 := by
  decide +kernel

def state1040 : State := ⟨1064961,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1039 : steps 16777215 512 state1039 = state1040 := by
  decide +kernel

def state1041 : State := ⟨1065985,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1040 : steps 16777215 512 state1040 = state1041 := by
  decide +kernel

def state1042 : State := ⟨1067009,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1041 : steps 16777215 512 state1041 = state1042 := by
  decide +kernel

def state1043 : State := ⟨1068033,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1042 : steps 16777215 512 state1042 = state1043 := by
  decide +kernel

def state1044 : State := ⟨1069057,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1043 : steps 16777215 512 state1043 = state1044 := by
  decide +kernel

def state1045 : State := ⟨1070081,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1044 : steps 16777215 512 state1044 = state1045 := by
  decide +kernel

def state1046 : State := ⟨1071105,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1045 : steps 16777215 512 state1045 = state1046 := by
  decide +kernel

def state1047 : State := ⟨1072129,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1046 : steps 16777215 512 state1046 = state1047 := by
  decide +kernel

def state1048 : State := ⟨1073153,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1047 : steps 16777215 512 state1047 = state1048 := by
  decide +kernel

def state1049 : State := ⟨1074177,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1048 : steps 16777215 512 state1048 = state1049 := by
  decide +kernel

def state1050 : State := ⟨1075201,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1049 : steps 16777215 512 state1049 = state1050 := by
  decide +kernel

def state1051 : State := ⟨1076225,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1050 : steps 16777215 512 state1050 = state1051 := by
  decide +kernel

def state1052 : State := ⟨1077249,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1051 : steps 16777215 512 state1051 = state1052 := by
  decide +kernel

def state1053 : State := ⟨1078273,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1052 : steps 16777215 512 state1052 = state1053 := by
  decide +kernel

def state1054 : State := ⟨1079297,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1053 : steps 16777215 512 state1053 = state1054 := by
  decide +kernel

def state1055 : State := ⟨1080321,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1054 : steps 16777215 512 state1054 = state1055 := by
  decide +kernel

def state1056 : State := ⟨1081345,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1055 : steps 16777215 512 state1055 = state1056 := by
  decide +kernel

def state1057 : State := ⟨1082369,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1056 : steps 16777215 512 state1056 = state1057 := by
  decide +kernel

def state1058 : State := ⟨1083393,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1057 : steps 16777215 512 state1057 = state1058 := by
  decide +kernel

def state1059 : State := ⟨1084417,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1058 : steps 16777215 512 state1058 = state1059 := by
  decide +kernel

def state1060 : State := ⟨1085441,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1059 : steps 16777215 512 state1059 = state1060 := by
  decide +kernel

def state1061 : State := ⟨1086465,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1060 : steps 16777215 512 state1060 = state1061 := by
  decide +kernel

def state1062 : State := ⟨1087489,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1061 : steps 16777215 512 state1061 = state1062 := by
  decide +kernel

def state1063 : State := ⟨1088513,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1062 : steps 16777215 512 state1062 = state1063 := by
  decide +kernel

def state1064 : State := ⟨1089537,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1063 : steps 16777215 512 state1063 = state1064 := by
  decide +kernel

def state1065 : State := ⟨1090561,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1064 : steps 16777215 512 state1064 = state1065 := by
  decide +kernel

def state1066 : State := ⟨1091585,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1065 : steps 16777215 512 state1065 = state1066 := by
  decide +kernel

def state1067 : State := ⟨1092609,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1066 : steps 16777215 512 state1066 = state1067 := by
  decide +kernel

def state1068 : State := ⟨1093633,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1067 : steps 16777215 512 state1067 = state1068 := by
  decide +kernel

def state1069 : State := ⟨1094657,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1068 : steps 16777215 512 state1068 = state1069 := by
  decide +kernel

def state1070 : State := ⟨1095681,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1069 : steps 16777215 512 state1069 = state1070 := by
  decide +kernel

def state1071 : State := ⟨1096705,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1070 : steps 16777215 512 state1070 = state1071 := by
  decide +kernel

def state1072 : State := ⟨1097729,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1071 : steps 16777215 512 state1071 = state1072 := by
  decide +kernel

def state1073 : State := ⟨1098753,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1072 : steps 16777215 512 state1072 = state1073 := by
  decide +kernel

def state1074 : State := ⟨1099777,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1073 : steps 16777215 512 state1073 = state1074 := by
  decide +kernel

def state1075 : State := ⟨1100801,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1074 : steps 16777215 512 state1074 = state1075 := by
  decide +kernel

def state1076 : State := ⟨1101825,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1075 : steps 16777215 512 state1075 = state1076 := by
  decide +kernel

def state1077 : State := ⟨1102849,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1076 : steps 16777215 512 state1076 = state1077 := by
  decide +kernel

def state1078 : State := ⟨1103873,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1077 : steps 16777215 512 state1077 = state1078 := by
  decide +kernel

def state1079 : State := ⟨1104897,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1078 : steps 16777215 512 state1078 = state1079 := by
  decide +kernel

def state1080 : State := ⟨1105921,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1079 : steps 16777215 512 state1079 = state1080 := by
  decide +kernel

def state1081 : State := ⟨1106945,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1080 : steps 16777215 512 state1080 = state1081 := by
  decide +kernel

def state1082 : State := ⟨1107969,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1081 : steps 16777215 512 state1081 = state1082 := by
  decide +kernel

def state1083 : State := ⟨1108993,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1082 : steps 16777215 512 state1082 = state1083 := by
  decide +kernel

def state1084 : State := ⟨1110017,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1083 : steps 16777215 512 state1083 = state1084 := by
  decide +kernel

def state1085 : State := ⟨1111041,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1084 : steps 16777215 512 state1084 = state1085 := by
  decide +kernel

def state1086 : State := ⟨1112065,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1085 : steps 16777215 512 state1085 = state1086 := by
  decide +kernel

def state1087 : State := ⟨1113089,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1086 : steps 16777215 512 state1086 = state1087 := by
  decide +kernel

def state1088 : State := ⟨1114113,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1087 : steps 16777215 512 state1087 = state1088 := by
  decide +kernel

def state1089 : State := ⟨1115137,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1088 : steps 16777215 512 state1088 = state1089 := by
  decide +kernel

def state1090 : State := ⟨1116161,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1089 : steps 16777215 512 state1089 = state1090 := by
  decide +kernel

def state1091 : State := ⟨1117185,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1090 : steps 16777215 512 state1090 = state1091 := by
  decide +kernel

def state1092 : State := ⟨1118209,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1091 : steps 16777215 512 state1091 = state1092 := by
  decide +kernel

def state1093 : State := ⟨1119233,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1092 : steps 16777215 512 state1092 = state1093 := by
  decide +kernel

def state1094 : State := ⟨1120257,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1093 : steps 16777215 512 state1093 = state1094 := by
  decide +kernel

def state1095 : State := ⟨1121281,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1094 : steps 16777215 512 state1094 = state1095 := by
  decide +kernel

def state1096 : State := ⟨1122305,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1095 : steps 16777215 512 state1095 = state1096 := by
  decide +kernel

def state1097 : State := ⟨1123329,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1096 : steps 16777215 512 state1096 = state1097 := by
  decide +kernel

def state1098 : State := ⟨1124353,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1097 : steps 16777215 512 state1097 = state1098 := by
  decide +kernel

def state1099 : State := ⟨1125377,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1098 : steps 16777215 512 state1098 = state1099 := by
  decide +kernel

def state1100 : State := ⟨1126401,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1099 : steps 16777215 512 state1099 = state1100 := by
  decide +kernel

def state1101 : State := ⟨1127425,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1100 : steps 16777215 512 state1100 = state1101 := by
  decide +kernel

def state1102 : State := ⟨1128449,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1101 : steps 16777215 512 state1101 = state1102 := by
  decide +kernel

def state1103 : State := ⟨1129473,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1102 : steps 16777215 512 state1102 = state1103 := by
  decide +kernel

def state1104 : State := ⟨1130497,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1103 : steps 16777215 512 state1103 = state1104 := by
  decide +kernel

def state1105 : State := ⟨1131521,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1104 : steps 16777215 512 state1104 = state1105 := by
  decide +kernel

def state1106 : State := ⟨1132545,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1105 : steps 16777215 512 state1105 = state1106 := by
  decide +kernel

def state1107 : State := ⟨1133569,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1106 : steps 16777215 512 state1106 = state1107 := by
  decide +kernel

def state1108 : State := ⟨1134593,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1107 : steps 16777215 512 state1107 = state1108 := by
  decide +kernel

def state1109 : State := ⟨1135617,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1108 : steps 16777215 512 state1108 = state1109 := by
  decide +kernel

def state1110 : State := ⟨1136641,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1109 : steps 16777215 512 state1109 = state1110 := by
  decide +kernel

def state1111 : State := ⟨1137665,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1110 : steps 16777215 512 state1110 = state1111 := by
  decide +kernel

def state1112 : State := ⟨1138689,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1111 : steps 16777215 512 state1111 = state1112 := by
  decide +kernel

def state1113 : State := ⟨1139713,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1112 : steps 16777215 512 state1112 = state1113 := by
  decide +kernel

def state1114 : State := ⟨1140737,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1113 : steps 16777215 512 state1113 = state1114 := by
  decide +kernel

def state1115 : State := ⟨1141761,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1114 : steps 16777215 512 state1114 = state1115 := by
  decide +kernel

def state1116 : State := ⟨1142785,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1115 : steps 16777215 512 state1115 = state1116 := by
  decide +kernel

def state1117 : State := ⟨1143809,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1116 : steps 16777215 512 state1116 = state1117 := by
  decide +kernel

def state1118 : State := ⟨1144833,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1117 : steps 16777215 512 state1117 = state1118 := by
  decide +kernel

def state1119 : State := ⟨1145857,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1118 : steps 16777215 512 state1118 = state1119 := by
  decide +kernel

def state1120 : State := ⟨1146881,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1119 : steps 16777215 512 state1119 = state1120 := by
  decide +kernel

def state1121 : State := ⟨1147905,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1120 : steps 16777215 512 state1120 = state1121 := by
  decide +kernel

def state1122 : State := ⟨1148929,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1121 : steps 16777215 512 state1121 = state1122 := by
  decide +kernel

def state1123 : State := ⟨1149953,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1122 : steps 16777215 512 state1122 = state1123 := by
  decide +kernel

def state1124 : State := ⟨1150977,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1123 : steps 16777215 512 state1123 = state1124 := by
  decide +kernel

def state1125 : State := ⟨1152001,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1124 : steps 16777215 512 state1124 = state1125 := by
  decide +kernel

def state1126 : State := ⟨1153025,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1125 : steps 16777215 512 state1125 = state1126 := by
  decide +kernel

def state1127 : State := ⟨1154049,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1126 : steps 16777215 512 state1126 = state1127 := by
  decide +kernel

def state1128 : State := ⟨1155073,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1127 : steps 16777215 512 state1127 = state1128 := by
  decide +kernel

def state1129 : State := ⟨1156097,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1128 : steps 16777215 512 state1128 = state1129 := by
  decide +kernel

def state1130 : State := ⟨1157121,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1129 : steps 16777215 512 state1129 = state1130 := by
  decide +kernel

def state1131 : State := ⟨1158145,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1130 : steps 16777215 512 state1130 = state1131 := by
  decide +kernel

def state1132 : State := ⟨1159169,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1131 : steps 16777215 512 state1131 = state1132 := by
  decide +kernel

def state1133 : State := ⟨1160193,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1132 : steps 16777215 512 state1132 = state1133 := by
  decide +kernel

def state1134 : State := ⟨1161217,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1133 : steps 16777215 512 state1133 = state1134 := by
  decide +kernel

def state1135 : State := ⟨1162241,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1134 : steps 16777215 512 state1134 = state1135 := by
  decide +kernel

def state1136 : State := ⟨1163265,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1135 : steps 16777215 512 state1135 = state1136 := by
  decide +kernel

def state1137 : State := ⟨1164289,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1136 : steps 16777215 512 state1136 = state1137 := by
  decide +kernel

def state1138 : State := ⟨1165313,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1137 : steps 16777215 512 state1137 = state1138 := by
  decide +kernel

def state1139 : State := ⟨1166337,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1138 : steps 16777215 512 state1138 = state1139 := by
  decide +kernel

def state1140 : State := ⟨1167361,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1139 : steps 16777215 512 state1139 = state1140 := by
  decide +kernel

def state1141 : State := ⟨1168385,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1140 : steps 16777215 512 state1140 = state1141 := by
  decide +kernel

def state1142 : State := ⟨1169409,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1141 : steps 16777215 512 state1141 = state1142 := by
  decide +kernel

def state1143 : State := ⟨1170433,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1142 : steps 16777215 512 state1142 = state1143 := by
  decide +kernel

def state1144 : State := ⟨1171457,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1143 : steps 16777215 512 state1143 = state1144 := by
  decide +kernel

def state1145 : State := ⟨1172481,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1144 : steps 16777215 512 state1144 = state1145 := by
  decide +kernel

def state1146 : State := ⟨1173505,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1145 : steps 16777215 512 state1145 = state1146 := by
  decide +kernel

def state1147 : State := ⟨1174529,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1146 : steps 16777215 512 state1146 = state1147 := by
  decide +kernel

def state1148 : State := ⟨1175553,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1147 : steps 16777215 512 state1147 = state1148 := by
  decide +kernel

def state1149 : State := ⟨1176577,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1148 : steps 16777215 512 state1148 = state1149 := by
  decide +kernel

def state1150 : State := ⟨1177601,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1149 : steps 16777215 512 state1149 = state1150 := by
  decide +kernel

def state1151 : State := ⟨1178625,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1150 : steps 16777215 512 state1150 = state1151 := by
  decide +kernel

def state1152 : State := ⟨1179649,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1151 : steps 16777215 512 state1151 = state1152 := by
  decide +kernel

def state1153 : State := ⟨1180673,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1152 : steps 16777215 512 state1152 = state1153 := by
  decide +kernel

def state1154 : State := ⟨1181697,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1153 : steps 16777215 512 state1153 = state1154 := by
  decide +kernel

def state1155 : State := ⟨1182721,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1154 : steps 16777215 512 state1154 = state1155 := by
  decide +kernel

def state1156 : State := ⟨1183745,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1155 : steps 16777215 512 state1155 = state1156 := by
  decide +kernel

def state1157 : State := ⟨1184769,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1156 : steps 16777215 512 state1156 = state1157 := by
  decide +kernel

def state1158 : State := ⟨1185793,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1157 : steps 16777215 512 state1157 = state1158 := by
  decide +kernel

def state1159 : State := ⟨1186817,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1158 : steps 16777215 512 state1158 = state1159 := by
  decide +kernel

def state1160 : State := ⟨1187841,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1159 : steps 16777215 512 state1159 = state1160 := by
  decide +kernel

def state1161 : State := ⟨1188865,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1160 : steps 16777215 512 state1160 = state1161 := by
  decide +kernel

def state1162 : State := ⟨1189889,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1161 : steps 16777215 512 state1161 = state1162 := by
  decide +kernel

def state1163 : State := ⟨1190913,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1162 : steps 16777215 512 state1162 = state1163 := by
  decide +kernel

def state1164 : State := ⟨1191937,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1163 : steps 16777215 512 state1163 = state1164 := by
  decide +kernel

def state1165 : State := ⟨1192961,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1164 : steps 16777215 512 state1164 = state1165 := by
  decide +kernel

def state1166 : State := ⟨1193985,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1165 : steps 16777215 512 state1165 = state1166 := by
  decide +kernel

def state1167 : State := ⟨1195009,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1166 : steps 16777215 512 state1166 = state1167 := by
  decide +kernel

def state1168 : State := ⟨1196033,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1167 : steps 16777215 512 state1167 = state1168 := by
  decide +kernel

def state1169 : State := ⟨1197057,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1168 : steps 16777215 512 state1168 = state1169 := by
  decide +kernel

def state1170 : State := ⟨1198081,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1169 : steps 16777215 512 state1169 = state1170 := by
  decide +kernel

def state1171 : State := ⟨1199105,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1170 : steps 16777215 512 state1170 = state1171 := by
  decide +kernel

def state1172 : State := ⟨1200129,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1171 : steps 16777215 512 state1171 = state1172 := by
  decide +kernel

def state1173 : State := ⟨1201153,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1172 : steps 16777215 512 state1172 = state1173 := by
  decide +kernel

def state1174 : State := ⟨1202177,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1173 : steps 16777215 512 state1173 = state1174 := by
  decide +kernel

def state1175 : State := ⟨1203201,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1174 : steps 16777215 512 state1174 = state1175 := by
  decide +kernel

def state1176 : State := ⟨1204225,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1175 : steps 16777215 512 state1175 = state1176 := by
  decide +kernel

def state1177 : State := ⟨1205249,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1176 : steps 16777215 512 state1176 = state1177 := by
  decide +kernel

def state1178 : State := ⟨1206273,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1177 : steps 16777215 512 state1177 = state1178 := by
  decide +kernel

def state1179 : State := ⟨1207297,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1178 : steps 16777215 512 state1178 = state1179 := by
  decide +kernel

def state1180 : State := ⟨1208321,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1179 : steps 16777215 512 state1179 = state1180 := by
  decide +kernel

def state1181 : State := ⟨1209345,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1180 : steps 16777215 512 state1180 = state1181 := by
  decide +kernel

def state1182 : State := ⟨1210369,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1181 : steps 16777215 512 state1181 = state1182 := by
  decide +kernel

def state1183 : State := ⟨1211393,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1182 : steps 16777215 512 state1182 = state1183 := by
  decide +kernel

def state1184 : State := ⟨1212417,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1183 : steps 16777215 512 state1183 = state1184 := by
  decide +kernel

def state1185 : State := ⟨1213441,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1184 : steps 16777215 512 state1184 = state1185 := by
  decide +kernel

def state1186 : State := ⟨1214465,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1185 : steps 16777215 512 state1185 = state1186 := by
  decide +kernel

def state1187 : State := ⟨1215489,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1186 : steps 16777215 512 state1186 = state1187 := by
  decide +kernel

def state1188 : State := ⟨1216513,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1187 : steps 16777215 512 state1187 = state1188 := by
  decide +kernel

def state1189 : State := ⟨1217537,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1188 : steps 16777215 512 state1188 = state1189 := by
  decide +kernel

def state1190 : State := ⟨1218561,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1189 : steps 16777215 512 state1189 = state1190 := by
  decide +kernel

def state1191 : State := ⟨1219585,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1190 : steps 16777215 512 state1190 = state1191 := by
  decide +kernel

def state1192 : State := ⟨1220609,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1191 : steps 16777215 512 state1191 = state1192 := by
  decide +kernel

def state1193 : State := ⟨1221633,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1192 : steps 16777215 512 state1192 = state1193 := by
  decide +kernel

def state1194 : State := ⟨1222657,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1193 : steps 16777215 512 state1193 = state1194 := by
  decide +kernel

def state1195 : State := ⟨1223681,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1194 : steps 16777215 512 state1194 = state1195 := by
  decide +kernel

def state1196 : State := ⟨1224705,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1195 : steps 16777215 512 state1195 = state1196 := by
  decide +kernel

def state1197 : State := ⟨1225729,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1196 : steps 16777215 512 state1196 = state1197 := by
  decide +kernel

def state1198 : State := ⟨1226753,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1197 : steps 16777215 512 state1197 = state1198 := by
  decide +kernel

def state1199 : State := ⟨1227777,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1198 : steps 16777215 512 state1198 = state1199 := by
  decide +kernel

def state1200 : State := ⟨1228801,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1199 : steps 16777215 512 state1199 = state1200 := by
  decide +kernel

def state1201 : State := ⟨1229825,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1200 : steps 16777215 512 state1200 = state1201 := by
  decide +kernel

def state1202 : State := ⟨1230849,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1201 : steps 16777215 512 state1201 = state1202 := by
  decide +kernel

def state1203 : State := ⟨1231873,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1202 : steps 16777215 512 state1202 = state1203 := by
  decide +kernel

def state1204 : State := ⟨1232897,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1203 : steps 16777215 512 state1203 = state1204 := by
  decide +kernel

def state1205 : State := ⟨1233921,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1204 : steps 16777215 512 state1204 = state1205 := by
  decide +kernel

def state1206 : State := ⟨1234945,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1205 : steps 16777215 512 state1205 = state1206 := by
  decide +kernel

def state1207 : State := ⟨1235969,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1206 : steps 16777215 512 state1206 = state1207 := by
  decide +kernel

def state1208 : State := ⟨1236993,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1207 : steps 16777215 512 state1207 = state1208 := by
  decide +kernel

def state1209 : State := ⟨1238017,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1208 : steps 16777215 512 state1208 = state1209 := by
  decide +kernel

def state1210 : State := ⟨1239041,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1209 : steps 16777215 512 state1209 = state1210 := by
  decide +kernel

def state1211 : State := ⟨1240065,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1210 : steps 16777215 512 state1210 = state1211 := by
  decide +kernel

def state1212 : State := ⟨1241089,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1211 : steps 16777215 512 state1211 = state1212 := by
  decide +kernel

def state1213 : State := ⟨1242113,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1212 : steps 16777215 512 state1212 = state1213 := by
  decide +kernel

def state1214 : State := ⟨1243137,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1213 : steps 16777215 512 state1213 = state1214 := by
  decide +kernel

def state1215 : State := ⟨1244161,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1214 : steps 16777215 512 state1214 = state1215 := by
  decide +kernel

def state1216 : State := ⟨1245185,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1215 : steps 16777215 512 state1215 = state1216 := by
  decide +kernel

def state1217 : State := ⟨1246209,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1216 : steps 16777215 512 state1216 = state1217 := by
  decide +kernel

def state1218 : State := ⟨1247233,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1217 : steps 16777215 512 state1217 = state1218 := by
  decide +kernel

def state1219 : State := ⟨1248257,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1218 : steps 16777215 512 state1218 = state1219 := by
  decide +kernel

def state1220 : State := ⟨1249281,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1219 : steps 16777215 512 state1219 = state1220 := by
  decide +kernel

def state1221 : State := ⟨1250305,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1220 : steps 16777215 512 state1220 = state1221 := by
  decide +kernel

def state1222 : State := ⟨1251329,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1221 : steps 16777215 512 state1221 = state1222 := by
  decide +kernel

def state1223 : State := ⟨1252353,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1222 : steps 16777215 512 state1222 = state1223 := by
  decide +kernel

def state1224 : State := ⟨1253377,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1223 : steps 16777215 512 state1223 = state1224 := by
  decide +kernel

def state1225 : State := ⟨1254401,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1224 : steps 16777215 512 state1224 = state1225 := by
  decide +kernel

def state1226 : State := ⟨1255425,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1225 : steps 16777215 512 state1225 = state1226 := by
  decide +kernel

def state1227 : State := ⟨1256449,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1226 : steps 16777215 512 state1226 = state1227 := by
  decide +kernel

def state1228 : State := ⟨1257473,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1227 : steps 16777215 512 state1227 = state1228 := by
  decide +kernel

def state1229 : State := ⟨1258497,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1228 : steps 16777215 512 state1228 = state1229 := by
  decide +kernel

def state1230 : State := ⟨1259521,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1229 : steps 16777215 512 state1229 = state1230 := by
  decide +kernel

def state1231 : State := ⟨1260545,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1230 : steps 16777215 512 state1230 = state1231 := by
  decide +kernel

def state1232 : State := ⟨1261569,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1231 : steps 16777215 512 state1231 = state1232 := by
  decide +kernel

def state1233 : State := ⟨1262593,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1232 : steps 16777215 512 state1232 = state1233 := by
  decide +kernel

def state1234 : State := ⟨1263617,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1233 : steps 16777215 512 state1233 = state1234 := by
  decide +kernel

def state1235 : State := ⟨1264641,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1234 : steps 16777215 512 state1234 = state1235 := by
  decide +kernel

def state1236 : State := ⟨1265665,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1235 : steps 16777215 512 state1235 = state1236 := by
  decide +kernel

def state1237 : State := ⟨1266689,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1236 : steps 16777215 512 state1236 = state1237 := by
  decide +kernel

def state1238 : State := ⟨1267713,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1237 : steps 16777215 512 state1237 = state1238 := by
  decide +kernel

def state1239 : State := ⟨1268737,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1238 : steps 16777215 512 state1238 = state1239 := by
  decide +kernel

def state1240 : State := ⟨1269761,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1239 : steps 16777215 512 state1239 = state1240 := by
  decide +kernel

def state1241 : State := ⟨1270785,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1240 : steps 16777215 512 state1240 = state1241 := by
  decide +kernel

def state1242 : State := ⟨1271809,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1241 : steps 16777215 512 state1241 = state1242 := by
  decide +kernel

def state1243 : State := ⟨1272833,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1242 : steps 16777215 512 state1242 = state1243 := by
  decide +kernel

def state1244 : State := ⟨1273857,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1243 : steps 16777215 512 state1243 = state1244 := by
  decide +kernel

def state1245 : State := ⟨1274881,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1244 : steps 16777215 512 state1244 = state1245 := by
  decide +kernel

def state1246 : State := ⟨1275905,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1245 : steps 16777215 512 state1245 = state1246 := by
  decide +kernel

def state1247 : State := ⟨1276929,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1246 : steps 16777215 512 state1246 = state1247 := by
  decide +kernel

def state1248 : State := ⟨1277953,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1247 : steps 16777215 512 state1247 = state1248 := by
  decide +kernel

def state1249 : State := ⟨1278977,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1248 : steps 16777215 512 state1248 = state1249 := by
  decide +kernel

def state1250 : State := ⟨1280001,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1249 : steps 16777215 512 state1249 = state1250 := by
  decide +kernel

def state1251 : State := ⟨1281025,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1250 : steps 16777215 512 state1250 = state1251 := by
  decide +kernel

def state1252 : State := ⟨1282049,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1251 : steps 16777215 512 state1251 = state1252 := by
  decide +kernel

def state1253 : State := ⟨1283073,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1252 : steps 16777215 512 state1252 = state1253 := by
  decide +kernel

def state1254 : State := ⟨1284097,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1253 : steps 16777215 512 state1253 = state1254 := by
  decide +kernel

def state1255 : State := ⟨1285121,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1254 : steps 16777215 512 state1254 = state1255 := by
  decide +kernel

def state1256 : State := ⟨1286145,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1255 : steps 16777215 512 state1255 = state1256 := by
  decide +kernel

def state1257 : State := ⟨1287169,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1256 : steps 16777215 512 state1256 = state1257 := by
  decide +kernel

def state1258 : State := ⟨1288193,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1257 : steps 16777215 512 state1257 = state1258 := by
  decide +kernel

def state1259 : State := ⟨1289217,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1258 : steps 16777215 512 state1258 = state1259 := by
  decide +kernel

def state1260 : State := ⟨1290241,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1259 : steps 16777215 512 state1259 = state1260 := by
  decide +kernel

def state1261 : State := ⟨1291265,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1260 : steps 16777215 512 state1260 = state1261 := by
  decide +kernel

def state1262 : State := ⟨1292289,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1261 : steps 16777215 512 state1261 = state1262 := by
  decide +kernel

def state1263 : State := ⟨1293313,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1262 : steps 16777215 512 state1262 = state1263 := by
  decide +kernel

def state1264 : State := ⟨1294337,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1263 : steps 16777215 512 state1263 = state1264 := by
  decide +kernel

def state1265 : State := ⟨1295361,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1264 : steps 16777215 512 state1264 = state1265 := by
  decide +kernel

def state1266 : State := ⟨1296385,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1265 : steps 16777215 512 state1265 = state1266 := by
  decide +kernel

def state1267 : State := ⟨1297409,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1266 : steps 16777215 512 state1266 = state1267 := by
  decide +kernel

def state1268 : State := ⟨1298433,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1267 : steps 16777215 512 state1267 = state1268 := by
  decide +kernel

def state1269 : State := ⟨1299457,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1268 : steps 16777215 512 state1268 = state1269 := by
  decide +kernel

def state1270 : State := ⟨1300481,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1269 : steps 16777215 512 state1269 = state1270 := by
  decide +kernel

def state1271 : State := ⟨1301505,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1270 : steps 16777215 512 state1270 = state1271 := by
  decide +kernel

def state1272 : State := ⟨1302529,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1271 : steps 16777215 512 state1271 = state1272 := by
  decide +kernel

def state1273 : State := ⟨1303553,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1272 : steps 16777215 512 state1272 = state1273 := by
  decide +kernel

def state1274 : State := ⟨1304577,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1273 : steps 16777215 512 state1273 = state1274 := by
  decide +kernel

def state1275 : State := ⟨1305601,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1274 : steps 16777215 512 state1274 = state1275 := by
  decide +kernel

def state1276 : State := ⟨1306625,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1275 : steps 16777215 512 state1275 = state1276 := by
  decide +kernel

def state1277 : State := ⟨1307649,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1276 : steps 16777215 512 state1276 = state1277 := by
  decide +kernel

def state1278 : State := ⟨1308673,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1277 : steps 16777215 512 state1277 = state1278 := by
  decide +kernel

def state1279 : State := ⟨1309697,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1278 : steps 16777215 512 state1278 = state1279 := by
  decide +kernel

def state1280 : State := ⟨1310721,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1279 : steps 16777215 512 state1279 = state1280 := by
  decide +kernel

def state1281 : State := ⟨1311745,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1280 : steps 16777215 512 state1280 = state1281 := by
  decide +kernel

def state1282 : State := ⟨1312769,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1281 : steps 16777215 512 state1281 = state1282 := by
  decide +kernel

def state1283 : State := ⟨1313793,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1282 : steps 16777215 512 state1282 = state1283 := by
  decide +kernel

def state1284 : State := ⟨1314817,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1283 : steps 16777215 512 state1283 = state1284 := by
  decide +kernel

def state1285 : State := ⟨1315841,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1284 : steps 16777215 512 state1284 = state1285 := by
  decide +kernel

def state1286 : State := ⟨1316865,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1285 : steps 16777215 512 state1285 = state1286 := by
  decide +kernel

def state1287 : State := ⟨1317889,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1286 : steps 16777215 512 state1286 = state1287 := by
  decide +kernel

def state1288 : State := ⟨1318913,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1287 : steps 16777215 512 state1287 = state1288 := by
  decide +kernel

def state1289 : State := ⟨1319937,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1288 : steps 16777215 512 state1288 = state1289 := by
  decide +kernel

def state1290 : State := ⟨1320961,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1289 : steps 16777215 512 state1289 = state1290 := by
  decide +kernel

def state1291 : State := ⟨1321985,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1290 : steps 16777215 512 state1290 = state1291 := by
  decide +kernel

def state1292 : State := ⟨1323009,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1291 : steps 16777215 512 state1291 = state1292 := by
  decide +kernel

def state1293 : State := ⟨1324033,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1292 : steps 16777215 512 state1292 = state1293 := by
  decide +kernel

def state1294 : State := ⟨1325057,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1293 : steps 16777215 512 state1293 = state1294 := by
  decide +kernel

def state1295 : State := ⟨1326081,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1294 : steps 16777215 512 state1294 = state1295 := by
  decide +kernel

def state1296 : State := ⟨1327105,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1295 : steps 16777215 512 state1295 = state1296 := by
  decide +kernel

def state1297 : State := ⟨1328129,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1296 : steps 16777215 512 state1296 = state1297 := by
  decide +kernel

def state1298 : State := ⟨1329153,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1297 : steps 16777215 512 state1297 = state1298 := by
  decide +kernel

def state1299 : State := ⟨1330177,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1298 : steps 16777215 512 state1298 = state1299 := by
  decide +kernel

def state1300 : State := ⟨1331201,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1299 : steps 16777215 512 state1299 = state1300 := by
  decide +kernel

def state1301 : State := ⟨1332225,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1300 : steps 16777215 512 state1300 = state1301 := by
  decide +kernel

def state1302 : State := ⟨1333249,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1301 : steps 16777215 512 state1301 = state1302 := by
  decide +kernel

def state1303 : State := ⟨1334273,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1302 : steps 16777215 512 state1302 = state1303 := by
  decide +kernel

def state1304 : State := ⟨1335297,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1303 : steps 16777215 512 state1303 = state1304 := by
  decide +kernel

def state1305 : State := ⟨1336321,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1304 : steps 16777215 512 state1304 = state1305 := by
  decide +kernel

def state1306 : State := ⟨1337345,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1305 : steps 16777215 512 state1305 = state1306 := by
  decide +kernel

def state1307 : State := ⟨1338369,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1306 : steps 16777215 512 state1306 = state1307 := by
  decide +kernel

def state1308 : State := ⟨1339393,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1307 : steps 16777215 512 state1307 = state1308 := by
  decide +kernel

def state1309 : State := ⟨1340417,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1308 : steps 16777215 512 state1308 = state1309 := by
  decide +kernel

def state1310 : State := ⟨1341441,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1309 : steps 16777215 512 state1309 = state1310 := by
  decide +kernel

def state1311 : State := ⟨1342465,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1310 : steps 16777215 512 state1310 = state1311 := by
  decide +kernel

def state1312 : State := ⟨1343489,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1311 : steps 16777215 512 state1311 = state1312 := by
  decide +kernel

def state1313 : State := ⟨1344513,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1312 : steps 16777215 512 state1312 = state1313 := by
  decide +kernel

def state1314 : State := ⟨1345537,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1313 : steps 16777215 512 state1313 = state1314 := by
  decide +kernel

def state1315 : State := ⟨1346561,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1314 : steps 16777215 512 state1314 = state1315 := by
  decide +kernel

def state1316 : State := ⟨1347585,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1315 : steps 16777215 512 state1315 = state1316 := by
  decide +kernel

def state1317 : State := ⟨1348609,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1316 : steps 16777215 512 state1316 = state1317 := by
  decide +kernel

def state1318 : State := ⟨1349633,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1317 : steps 16777215 512 state1317 = state1318 := by
  decide +kernel

def state1319 : State := ⟨1350657,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1318 : steps 16777215 512 state1318 = state1319 := by
  decide +kernel

def state1320 : State := ⟨1351681,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1319 : steps 16777215 512 state1319 = state1320 := by
  decide +kernel

def state1321 : State := ⟨1352705,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1320 : steps 16777215 512 state1320 = state1321 := by
  decide +kernel

def state1322 : State := ⟨1353729,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1321 : steps 16777215 512 state1321 = state1322 := by
  decide +kernel

def state1323 : State := ⟨1354753,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1322 : steps 16777215 512 state1322 = state1323 := by
  decide +kernel

def state1324 : State := ⟨1355777,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1323 : steps 16777215 512 state1323 = state1324 := by
  decide +kernel

def state1325 : State := ⟨1356801,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1324 : steps 16777215 512 state1324 = state1325 := by
  decide +kernel

def state1326 : State := ⟨1357825,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1325 : steps 16777215 512 state1325 = state1326 := by
  decide +kernel

def state1327 : State := ⟨1358849,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1326 : steps 16777215 512 state1326 = state1327 := by
  decide +kernel

def state1328 : State := ⟨1359873,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1327 : steps 16777215 512 state1327 = state1328 := by
  decide +kernel

def state1329 : State := ⟨1360897,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1328 : steps 16777215 512 state1328 = state1329 := by
  decide +kernel

def state1330 : State := ⟨1361921,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1329 : steps 16777215 512 state1329 = state1330 := by
  decide +kernel

def state1331 : State := ⟨1362945,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1330 : steps 16777215 512 state1330 = state1331 := by
  decide +kernel

def state1332 : State := ⟨1363969,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1331 : steps 16777215 512 state1331 = state1332 := by
  decide +kernel

def state1333 : State := ⟨1364993,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1332 : steps 16777215 512 state1332 = state1333 := by
  decide +kernel

def state1334 : State := ⟨1366017,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1333 : steps 16777215 512 state1333 = state1334 := by
  decide +kernel

def state1335 : State := ⟨1367041,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1334 : steps 16777215 512 state1334 = state1335 := by
  decide +kernel

def state1336 : State := ⟨1368065,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1335 : steps 16777215 512 state1335 = state1336 := by
  decide +kernel

def state1337 : State := ⟨1369089,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1336 : steps 16777215 512 state1336 = state1337 := by
  decide +kernel

def state1338 : State := ⟨1370113,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1337 : steps 16777215 512 state1337 = state1338 := by
  decide +kernel

def state1339 : State := ⟨1371137,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1338 : steps 16777215 512 state1338 = state1339 := by
  decide +kernel

def state1340 : State := ⟨1372161,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1339 : steps 16777215 512 state1339 = state1340 := by
  decide +kernel

def state1341 : State := ⟨1373185,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1340 : steps 16777215 512 state1340 = state1341 := by
  decide +kernel

def state1342 : State := ⟨1374209,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1341 : steps 16777215 512 state1341 = state1342 := by
  decide +kernel

def state1343 : State := ⟨1375233,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1342 : steps 16777215 512 state1342 = state1343 := by
  decide +kernel

def state1344 : State := ⟨1376257,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1343 : steps 16777215 512 state1343 = state1344 := by
  decide +kernel

def state1345 : State := ⟨1377281,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1344 : steps 16777215 512 state1344 = state1345 := by
  decide +kernel

def state1346 : State := ⟨1378305,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1345 : steps 16777215 512 state1345 = state1346 := by
  decide +kernel

def state1347 : State := ⟨1379329,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1346 : steps 16777215 512 state1346 = state1347 := by
  decide +kernel

def state1348 : State := ⟨1380353,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1347 : steps 16777215 512 state1347 = state1348 := by
  decide +kernel

def state1349 : State := ⟨1381377,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1348 : steps 16777215 512 state1348 = state1349 := by
  decide +kernel

def state1350 : State := ⟨1382401,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1349 : steps 16777215 512 state1349 = state1350 := by
  decide +kernel

def state1351 : State := ⟨1383425,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1350 : steps 16777215 512 state1350 = state1351 := by
  decide +kernel

def state1352 : State := ⟨1384449,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1351 : steps 16777215 512 state1351 = state1352 := by
  decide +kernel

def state1353 : State := ⟨1385473,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1352 : steps 16777215 512 state1352 = state1353 := by
  decide +kernel

def state1354 : State := ⟨1386497,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1353 : steps 16777215 512 state1353 = state1354 := by
  decide +kernel

def state1355 : State := ⟨1387521,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1354 : steps 16777215 512 state1354 = state1355 := by
  decide +kernel

def state1356 : State := ⟨1388545,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1355 : steps 16777215 512 state1355 = state1356 := by
  decide +kernel

def state1357 : State := ⟨1389569,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1356 : steps 16777215 512 state1356 = state1357 := by
  decide +kernel

def state1358 : State := ⟨1390593,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1357 : steps 16777215 512 state1357 = state1358 := by
  decide +kernel

def state1359 : State := ⟨1391617,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1358 : steps 16777215 512 state1358 = state1359 := by
  decide +kernel

def state1360 : State := ⟨1392641,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1359 : steps 16777215 512 state1359 = state1360 := by
  decide +kernel

def state1361 : State := ⟨1393665,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1360 : steps 16777215 512 state1360 = state1361 := by
  decide +kernel

def state1362 : State := ⟨1394689,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1361 : steps 16777215 512 state1361 = state1362 := by
  decide +kernel

def state1363 : State := ⟨1395713,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1362 : steps 16777215 512 state1362 = state1363 := by
  decide +kernel

def state1364 : State := ⟨1396737,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1363 : steps 16777215 512 state1363 = state1364 := by
  decide +kernel

def state1365 : State := ⟨1397761,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1364 : steps 16777215 512 state1364 = state1365 := by
  decide +kernel

def state1366 : State := ⟨1398785,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1365 : steps 16777215 512 state1365 = state1366 := by
  decide +kernel

def state1367 : State := ⟨1399809,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1366 : steps 16777215 512 state1366 = state1367 := by
  decide +kernel

def state1368 : State := ⟨1400833,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1367 : steps 16777215 512 state1367 = state1368 := by
  decide +kernel

def state1369 : State := ⟨1401857,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1368 : steps 16777215 512 state1368 = state1369 := by
  decide +kernel

def state1370 : State := ⟨1402881,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1369 : steps 16777215 512 state1369 = state1370 := by
  decide +kernel

def state1371 : State := ⟨1403905,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1370 : steps 16777215 512 state1370 = state1371 := by
  decide +kernel

def state1372 : State := ⟨1404929,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1371 : steps 16777215 512 state1371 = state1372 := by
  decide +kernel

def state1373 : State := ⟨1405953,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1372 : steps 16777215 512 state1372 = state1373 := by
  decide +kernel

def state1374 : State := ⟨1406977,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1373 : steps 16777215 512 state1373 = state1374 := by
  decide +kernel

def state1375 : State := ⟨1408001,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1374 : steps 16777215 512 state1374 = state1375 := by
  decide +kernel

def state1376 : State := ⟨1409025,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1375 : steps 16777215 512 state1375 = state1376 := by
  decide +kernel

def state1377 : State := ⟨1410049,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1376 : steps 16777215 512 state1376 = state1377 := by
  decide +kernel

def state1378 : State := ⟨1411073,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1377 : steps 16777215 512 state1377 = state1378 := by
  decide +kernel

def state1379 : State := ⟨1412097,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1378 : steps 16777215 512 state1378 = state1379 := by
  decide +kernel

def state1380 : State := ⟨1413121,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1379 : steps 16777215 512 state1379 = state1380 := by
  decide +kernel

def state1381 : State := ⟨1414145,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1380 : steps 16777215 512 state1380 = state1381 := by
  decide +kernel

def state1382 : State := ⟨1415169,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1381 : steps 16777215 512 state1381 = state1382 := by
  decide +kernel

def state1383 : State := ⟨1416193,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1382 : steps 16777215 512 state1382 = state1383 := by
  decide +kernel

def state1384 : State := ⟨1417217,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1383 : steps 16777215 512 state1383 = state1384 := by
  decide +kernel

def state1385 : State := ⟨1418241,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1384 : steps 16777215 512 state1384 = state1385 := by
  decide +kernel

def state1386 : State := ⟨1419265,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1385 : steps 16777215 512 state1385 = state1386 := by
  decide +kernel

def state1387 : State := ⟨1420289,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1386 : steps 16777215 512 state1386 = state1387 := by
  decide +kernel

def state1388 : State := ⟨1421313,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1387 : steps 16777215 512 state1387 = state1388 := by
  decide +kernel

def state1389 : State := ⟨1422337,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1388 : steps 16777215 512 state1388 = state1389 := by
  decide +kernel

def state1390 : State := ⟨1423361,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1389 : steps 16777215 512 state1389 = state1390 := by
  decide +kernel

def state1391 : State := ⟨1424385,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1390 : steps 16777215 512 state1390 = state1391 := by
  decide +kernel

def state1392 : State := ⟨1425409,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1391 : steps 16777215 512 state1391 = state1392 := by
  decide +kernel

def state1393 : State := ⟨1426433,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1392 : steps 16777215 512 state1392 = state1393 := by
  decide +kernel

def state1394 : State := ⟨1427457,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1393 : steps 16777215 512 state1393 = state1394 := by
  decide +kernel

def state1395 : State := ⟨1428481,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1394 : steps 16777215 512 state1394 = state1395 := by
  decide +kernel

def state1396 : State := ⟨1429505,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1395 : steps 16777215 512 state1395 = state1396 := by
  decide +kernel

def state1397 : State := ⟨1430529,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1396 : steps 16777215 512 state1396 = state1397 := by
  decide +kernel

def state1398 : State := ⟨1431553,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1397 : steps 16777215 512 state1397 = state1398 := by
  decide +kernel

def state1399 : State := ⟨1432577,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1398 : steps 16777215 512 state1398 = state1399 := by
  decide +kernel

def state1400 : State := ⟨1433601,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1399 : steps 16777215 512 state1399 = state1400 := by
  decide +kernel

def state1401 : State := ⟨1434625,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1400 : steps 16777215 512 state1400 = state1401 := by
  decide +kernel

def state1402 : State := ⟨1435649,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1401 : steps 16777215 512 state1401 = state1402 := by
  decide +kernel

def state1403 : State := ⟨1436673,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1402 : steps 16777215 512 state1402 = state1403 := by
  decide +kernel

def state1404 : State := ⟨1437697,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1403 : steps 16777215 512 state1403 = state1404 := by
  decide +kernel

def state1405 : State := ⟨1438721,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1404 : steps 16777215 512 state1404 = state1405 := by
  decide +kernel

def state1406 : State := ⟨1439745,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1405 : steps 16777215 512 state1405 = state1406 := by
  decide +kernel

def state1407 : State := ⟨1440769,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1406 : steps 16777215 512 state1406 = state1407 := by
  decide +kernel

def state1408 : State := ⟨1441793,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1407 : steps 16777215 512 state1407 = state1408 := by
  decide +kernel

def state1409 : State := ⟨1442817,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1408 : steps 16777215 512 state1408 = state1409 := by
  decide +kernel

def state1410 : State := ⟨1443841,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1409 : steps 16777215 512 state1409 = state1410 := by
  decide +kernel

def state1411 : State := ⟨1444865,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1410 : steps 16777215 512 state1410 = state1411 := by
  decide +kernel

def state1412 : State := ⟨1445889,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1411 : steps 16777215 512 state1411 = state1412 := by
  decide +kernel

def state1413 : State := ⟨1446913,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1412 : steps 16777215 512 state1412 = state1413 := by
  decide +kernel

def state1414 : State := ⟨1447937,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1413 : steps 16777215 512 state1413 = state1414 := by
  decide +kernel

def state1415 : State := ⟨1448961,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1414 : steps 16777215 512 state1414 = state1415 := by
  decide +kernel

def state1416 : State := ⟨1449985,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1415 : steps 16777215 512 state1415 = state1416 := by
  decide +kernel

def state1417 : State := ⟨1451009,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1416 : steps 16777215 512 state1416 = state1417 := by
  decide +kernel

def state1418 : State := ⟨1452033,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1417 : steps 16777215 512 state1417 = state1418 := by
  decide +kernel

def state1419 : State := ⟨1453057,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1418 : steps 16777215 512 state1418 = state1419 := by
  decide +kernel

def state1420 : State := ⟨1454081,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1419 : steps 16777215 512 state1419 = state1420 := by
  decide +kernel

def state1421 : State := ⟨1455105,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1420 : steps 16777215 512 state1420 = state1421 := by
  decide +kernel

def state1422 : State := ⟨1456129,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1421 : steps 16777215 512 state1421 = state1422 := by
  decide +kernel

def state1423 : State := ⟨1457153,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1422 : steps 16777215 512 state1422 = state1423 := by
  decide +kernel

def state1424 : State := ⟨1458177,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1423 : steps 16777215 512 state1423 = state1424 := by
  decide +kernel

def state1425 : State := ⟨1459201,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1424 : steps 16777215 512 state1424 = state1425 := by
  decide +kernel

def state1426 : State := ⟨1460225,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1425 : steps 16777215 512 state1425 = state1426 := by
  decide +kernel

def state1427 : State := ⟨1461249,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1426 : steps 16777215 512 state1426 = state1427 := by
  decide +kernel

def state1428 : State := ⟨1462273,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1427 : steps 16777215 512 state1427 = state1428 := by
  decide +kernel

def state1429 : State := ⟨1463297,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1428 : steps 16777215 512 state1428 = state1429 := by
  decide +kernel

def state1430 : State := ⟨1464321,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1429 : steps 16777215 512 state1429 = state1430 := by
  decide +kernel

def state1431 : State := ⟨1465345,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1430 : steps 16777215 512 state1430 = state1431 := by
  decide +kernel

def state1432 : State := ⟨1466369,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1431 : steps 16777215 512 state1431 = state1432 := by
  decide +kernel

def state1433 : State := ⟨1467393,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1432 : steps 16777215 512 state1432 = state1433 := by
  decide +kernel

def state1434 : State := ⟨1468417,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1433 : steps 16777215 512 state1433 = state1434 := by
  decide +kernel

def state1435 : State := ⟨1469441,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1434 : steps 16777215 512 state1434 = state1435 := by
  decide +kernel

def state1436 : State := ⟨1470465,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1435 : steps 16777215 512 state1435 = state1436 := by
  decide +kernel

def state1437 : State := ⟨1471489,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1436 : steps 16777215 512 state1436 = state1437 := by
  decide +kernel

def state1438 : State := ⟨1472513,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1437 : steps 16777215 512 state1437 = state1438 := by
  decide +kernel

def state1439 : State := ⟨1473537,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1438 : steps 16777215 512 state1438 = state1439 := by
  decide +kernel

def state1440 : State := ⟨1474561,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1439 : steps 16777215 512 state1439 = state1440 := by
  decide +kernel

def state1441 : State := ⟨1475585,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1440 : steps 16777215 512 state1440 = state1441 := by
  decide +kernel

def state1442 : State := ⟨1476609,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1441 : steps 16777215 512 state1441 = state1442 := by
  decide +kernel

def state1443 : State := ⟨1477633,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1442 : steps 16777215 512 state1442 = state1443 := by
  decide +kernel

def state1444 : State := ⟨1478657,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1443 : steps 16777215 512 state1443 = state1444 := by
  decide +kernel

def state1445 : State := ⟨1479681,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1444 : steps 16777215 512 state1444 = state1445 := by
  decide +kernel

def state1446 : State := ⟨1480705,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1445 : steps 16777215 512 state1445 = state1446 := by
  decide +kernel

def state1447 : State := ⟨1481729,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1446 : steps 16777215 512 state1446 = state1447 := by
  decide +kernel

def state1448 : State := ⟨1482753,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1447 : steps 16777215 512 state1447 = state1448 := by
  decide +kernel

def state1449 : State := ⟨1483777,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1448 : steps 16777215 512 state1448 = state1449 := by
  decide +kernel

def state1450 : State := ⟨1484801,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1449 : steps 16777215 512 state1449 = state1450 := by
  decide +kernel

def state1451 : State := ⟨1485825,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1450 : steps 16777215 512 state1450 = state1451 := by
  decide +kernel

def state1452 : State := ⟨1486849,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1451 : steps 16777215 512 state1451 = state1452 := by
  decide +kernel

def state1453 : State := ⟨1487873,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1452 : steps 16777215 512 state1452 = state1453 := by
  decide +kernel

def state1454 : State := ⟨1488897,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1453 : steps 16777215 512 state1453 = state1454 := by
  decide +kernel

def state1455 : State := ⟨1489921,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1454 : steps 16777215 512 state1454 = state1455 := by
  decide +kernel

def state1456 : State := ⟨1490945,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1455 : steps 16777215 512 state1455 = state1456 := by
  decide +kernel

def state1457 : State := ⟨1491969,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1456 : steps 16777215 512 state1456 = state1457 := by
  decide +kernel

def state1458 : State := ⟨1492993,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1457 : steps 16777215 512 state1457 = state1458 := by
  decide +kernel

def state1459 : State := ⟨1494017,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1458 : steps 16777215 512 state1458 = state1459 := by
  decide +kernel

def state1460 : State := ⟨1495041,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1459 : steps 16777215 512 state1459 = state1460 := by
  decide +kernel

def state1461 : State := ⟨1496065,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1460 : steps 16777215 512 state1460 = state1461 := by
  decide +kernel

def state1462 : State := ⟨1497089,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1461 : steps 16777215 512 state1461 = state1462 := by
  decide +kernel

def state1463 : State := ⟨1498113,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1462 : steps 16777215 512 state1462 = state1463 := by
  decide +kernel

def state1464 : State := ⟨1499137,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1463 : steps 16777215 512 state1463 = state1464 := by
  decide +kernel

def state1465 : State := ⟨1500161,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1464 : steps 16777215 512 state1464 = state1465 := by
  decide +kernel

def state1466 : State := ⟨1501185,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1465 : steps 16777215 512 state1465 = state1466 := by
  decide +kernel

def state1467 : State := ⟨1502209,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1466 : steps 16777215 512 state1466 = state1467 := by
  decide +kernel

def state1468 : State := ⟨1503233,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1467 : steps 16777215 512 state1467 = state1468 := by
  decide +kernel

def state1469 : State := ⟨1504257,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1468 : steps 16777215 512 state1468 = state1469 := by
  decide +kernel

def state1470 : State := ⟨1505281,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1469 : steps 16777215 512 state1469 = state1470 := by
  decide +kernel

def state1471 : State := ⟨1506305,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1470 : steps 16777215 512 state1470 = state1471 := by
  decide +kernel

def state1472 : State := ⟨1507329,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1471 : steps 16777215 512 state1471 = state1472 := by
  decide +kernel

def state1473 : State := ⟨1508353,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1472 : steps 16777215 512 state1472 = state1473 := by
  decide +kernel

def state1474 : State := ⟨1509377,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1473 : steps 16777215 512 state1473 = state1474 := by
  decide +kernel

def state1475 : State := ⟨1510401,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1474 : steps 16777215 512 state1474 = state1475 := by
  decide +kernel

def state1476 : State := ⟨1511425,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1475 : steps 16777215 512 state1475 = state1476 := by
  decide +kernel

def state1477 : State := ⟨1512449,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1476 : steps 16777215 512 state1476 = state1477 := by
  decide +kernel

def state1478 : State := ⟨1513473,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1477 : steps 16777215 512 state1477 = state1478 := by
  decide +kernel

def state1479 : State := ⟨1514497,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1478 : steps 16777215 512 state1478 = state1479 := by
  decide +kernel

def state1480 : State := ⟨1515521,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1479 : steps 16777215 512 state1479 = state1480 := by
  decide +kernel

def state1481 : State := ⟨1516545,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1480 : steps 16777215 512 state1480 = state1481 := by
  decide +kernel

def state1482 : State := ⟨1517569,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1481 : steps 16777215 512 state1481 = state1482 := by
  decide +kernel

def state1483 : State := ⟨1518593,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1482 : steps 16777215 512 state1482 = state1483 := by
  decide +kernel

def state1484 : State := ⟨1519617,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1483 : steps 16777215 512 state1483 = state1484 := by
  decide +kernel

def state1485 : State := ⟨1520641,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1484 : steps 16777215 512 state1484 = state1485 := by
  decide +kernel

def state1486 : State := ⟨1521665,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1485 : steps 16777215 512 state1485 = state1486 := by
  decide +kernel

def state1487 : State := ⟨1522689,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1486 : steps 16777215 512 state1486 = state1487 := by
  decide +kernel

def state1488 : State := ⟨1523713,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1487 : steps 16777215 512 state1487 = state1488 := by
  decide +kernel

def state1489 : State := ⟨1524737,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1488 : steps 16777215 512 state1488 = state1489 := by
  decide +kernel

def state1490 : State := ⟨1525761,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1489 : steps 16777215 512 state1489 = state1490 := by
  decide +kernel

def state1491 : State := ⟨1526785,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1490 : steps 16777215 512 state1490 = state1491 := by
  decide +kernel

def state1492 : State := ⟨1527809,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1491 : steps 16777215 512 state1491 = state1492 := by
  decide +kernel

def state1493 : State := ⟨1528833,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1492 : steps 16777215 512 state1492 = state1493 := by
  decide +kernel

def state1494 : State := ⟨1529857,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1493 : steps 16777215 512 state1493 = state1494 := by
  decide +kernel

def state1495 : State := ⟨1530881,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1494 : steps 16777215 512 state1494 = state1495 := by
  decide +kernel

def state1496 : State := ⟨1531905,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1495 : steps 16777215 512 state1495 = state1496 := by
  decide +kernel

def state1497 : State := ⟨1532929,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1496 : steps 16777215 512 state1496 = state1497 := by
  decide +kernel

def state1498 : State := ⟨1533953,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1497 : steps 16777215 512 state1497 = state1498 := by
  decide +kernel

def state1499 : State := ⟨1534977,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1498 : steps 16777215 512 state1498 = state1499 := by
  decide +kernel

def state1500 : State := ⟨1536001,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1499 : steps 16777215 512 state1499 = state1500 := by
  decide +kernel

def state1501 : State := ⟨1537025,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1500 : steps 16777215 512 state1500 = state1501 := by
  decide +kernel

def state1502 : State := ⟨1538049,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1501 : steps 16777215 512 state1501 = state1502 := by
  decide +kernel

def state1503 : State := ⟨1539073,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1502 : steps 16777215 512 state1502 = state1503 := by
  decide +kernel

def state1504 : State := ⟨1540097,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1503 : steps 16777215 512 state1503 = state1504 := by
  decide +kernel

def state1505 : State := ⟨1541121,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1504 : steps 16777215 512 state1504 = state1505 := by
  decide +kernel

def state1506 : State := ⟨1542145,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1505 : steps 16777215 512 state1505 = state1506 := by
  decide +kernel

def state1507 : State := ⟨1543169,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1506 : steps 16777215 512 state1506 = state1507 := by
  decide +kernel

def state1508 : State := ⟨1544193,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1507 : steps 16777215 512 state1507 = state1508 := by
  decide +kernel

def state1509 : State := ⟨1545217,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1508 : steps 16777215 512 state1508 = state1509 := by
  decide +kernel

def state1510 : State := ⟨1546241,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1509 : steps 16777215 512 state1509 = state1510 := by
  decide +kernel

def state1511 : State := ⟨1547265,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1510 : steps 16777215 512 state1510 = state1511 := by
  decide +kernel

def state1512 : State := ⟨1548289,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1511 : steps 16777215 512 state1511 = state1512 := by
  decide +kernel

def state1513 : State := ⟨1549313,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1512 : steps 16777215 512 state1512 = state1513 := by
  decide +kernel

def state1514 : State := ⟨1550337,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1513 : steps 16777215 512 state1513 = state1514 := by
  decide +kernel

def state1515 : State := ⟨1551361,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1514 : steps 16777215 512 state1514 = state1515 := by
  decide +kernel

def state1516 : State := ⟨1552385,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1515 : steps 16777215 512 state1515 = state1516 := by
  decide +kernel

def state1517 : State := ⟨1553409,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1516 : steps 16777215 512 state1516 = state1517 := by
  decide +kernel

def state1518 : State := ⟨1554433,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1517 : steps 16777215 512 state1517 = state1518 := by
  decide +kernel

def state1519 : State := ⟨1555457,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1518 : steps 16777215 512 state1518 = state1519 := by
  decide +kernel

def state1520 : State := ⟨1556481,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1519 : steps 16777215 512 state1519 = state1520 := by
  decide +kernel

def state1521 : State := ⟨1557505,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1520 : steps 16777215 512 state1520 = state1521 := by
  decide +kernel

def state1522 : State := ⟨1558529,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1521 : steps 16777215 512 state1521 = state1522 := by
  decide +kernel

def state1523 : State := ⟨1559553,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1522 : steps 16777215 512 state1522 = state1523 := by
  decide +kernel

def state1524 : State := ⟨1560577,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1523 : steps 16777215 512 state1523 = state1524 := by
  decide +kernel

def state1525 : State := ⟨1561601,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1524 : steps 16777215 512 state1524 = state1525 := by
  decide +kernel

def state1526 : State := ⟨1562625,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1525 : steps 16777215 512 state1525 = state1526 := by
  decide +kernel

def state1527 : State := ⟨1563649,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1526 : steps 16777215 512 state1526 = state1527 := by
  decide +kernel

def state1528 : State := ⟨1564673,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1527 : steps 16777215 512 state1527 = state1528 := by
  decide +kernel

def state1529 : State := ⟨1565697,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1528 : steps 16777215 512 state1528 = state1529 := by
  decide +kernel

def state1530 : State := ⟨1566721,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1529 : steps 16777215 512 state1529 = state1530 := by
  decide +kernel

def state1531 : State := ⟨1567745,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1530 : steps 16777215 512 state1530 = state1531 := by
  decide +kernel

def state1532 : State := ⟨1568769,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1531 : steps 16777215 512 state1531 = state1532 := by
  decide +kernel

def state1533 : State := ⟨1569793,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1532 : steps 16777215 512 state1532 = state1533 := by
  decide +kernel

def state1534 : State := ⟨1570817,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1533 : steps 16777215 512 state1533 = state1534 := by
  decide +kernel

def state1535 : State := ⟨1571841,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1534 : steps 16777215 512 state1534 = state1535 := by
  decide +kernel

def state1536 : State := ⟨1572865,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1535 : steps 16777215 512 state1535 = state1536 := by
  decide +kernel

def state1537 : State := ⟨1573889,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1536 : steps 16777215 512 state1536 = state1537 := by
  decide +kernel

def state1538 : State := ⟨1574913,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1537 : steps 16777215 512 state1537 = state1538 := by
  decide +kernel

def state1539 : State := ⟨1575937,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1538 : steps 16777215 512 state1538 = state1539 := by
  decide +kernel

def state1540 : State := ⟨1576961,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1539 : steps 16777215 512 state1539 = state1540 := by
  decide +kernel

def state1541 : State := ⟨1577985,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1540 : steps 16777215 512 state1540 = state1541 := by
  decide +kernel

def state1542 : State := ⟨1579009,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1541 : steps 16777215 512 state1541 = state1542 := by
  decide +kernel

def state1543 : State := ⟨1580033,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1542 : steps 16777215 512 state1542 = state1543 := by
  decide +kernel

def state1544 : State := ⟨1581057,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1543 : steps 16777215 512 state1543 = state1544 := by
  decide +kernel

def state1545 : State := ⟨1582081,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1544 : steps 16777215 512 state1544 = state1545 := by
  decide +kernel

def state1546 : State := ⟨1583105,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1545 : steps 16777215 512 state1545 = state1546 := by
  decide +kernel

def state1547 : State := ⟨1584129,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1546 : steps 16777215 512 state1546 = state1547 := by
  decide +kernel

def state1548 : State := ⟨1585153,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1547 : steps 16777215 512 state1547 = state1548 := by
  decide +kernel

def state1549 : State := ⟨1586177,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1548 : steps 16777215 512 state1548 = state1549 := by
  decide +kernel

def state1550 : State := ⟨1587201,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1549 : steps 16777215 512 state1549 = state1550 := by
  decide +kernel

def state1551 : State := ⟨1588225,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1550 : steps 16777215 512 state1550 = state1551 := by
  decide +kernel

def state1552 : State := ⟨1589249,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1551 : steps 16777215 512 state1551 = state1552 := by
  decide +kernel

def state1553 : State := ⟨1590273,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1552 : steps 16777215 512 state1552 = state1553 := by
  decide +kernel

def state1554 : State := ⟨1591297,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1553 : steps 16777215 512 state1553 = state1554 := by
  decide +kernel

def state1555 : State := ⟨1592321,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1554 : steps 16777215 512 state1554 = state1555 := by
  decide +kernel

def state1556 : State := ⟨1593345,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1555 : steps 16777215 512 state1555 = state1556 := by
  decide +kernel

def state1557 : State := ⟨1594369,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1556 : steps 16777215 512 state1556 = state1557 := by
  decide +kernel

def state1558 : State := ⟨1595393,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1557 : steps 16777215 512 state1557 = state1558 := by
  decide +kernel

def state1559 : State := ⟨1596417,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1558 : steps 16777215 512 state1558 = state1559 := by
  decide +kernel

def state1560 : State := ⟨1597441,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1559 : steps 16777215 512 state1559 = state1560 := by
  decide +kernel

def state1561 : State := ⟨1598465,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1560 : steps 16777215 512 state1560 = state1561 := by
  decide +kernel

def state1562 : State := ⟨1599489,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1561 : steps 16777215 512 state1561 = state1562 := by
  decide +kernel

def state1563 : State := ⟨1600513,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1562 : steps 16777215 512 state1562 = state1563 := by
  decide +kernel

def state1564 : State := ⟨1601537,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1563 : steps 16777215 512 state1563 = state1564 := by
  decide +kernel

def state1565 : State := ⟨1602561,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1564 : steps 16777215 512 state1564 = state1565 := by
  decide +kernel

def state1566 : State := ⟨1603585,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1565 : steps 16777215 512 state1565 = state1566 := by
  decide +kernel

def state1567 : State := ⟨1604609,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1566 : steps 16777215 512 state1566 = state1567 := by
  decide +kernel

def state1568 : State := ⟨1605633,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1567 : steps 16777215 512 state1567 = state1568 := by
  decide +kernel

def state1569 : State := ⟨1606657,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1568 : steps 16777215 512 state1568 = state1569 := by
  decide +kernel

def state1570 : State := ⟨1607681,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1569 : steps 16777215 512 state1569 = state1570 := by
  decide +kernel

def state1571 : State := ⟨1608705,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1570 : steps 16777215 512 state1570 = state1571 := by
  decide +kernel

def state1572 : State := ⟨1609729,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1571 : steps 16777215 512 state1571 = state1572 := by
  decide +kernel

def state1573 : State := ⟨1610753,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1572 : steps 16777215 512 state1572 = state1573 := by
  decide +kernel

def state1574 : State := ⟨1611777,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1573 : steps 16777215 512 state1573 = state1574 := by
  decide +kernel

def state1575 : State := ⟨1612801,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1574 : steps 16777215 512 state1574 = state1575 := by
  decide +kernel

def state1576 : State := ⟨1613825,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1575 : steps 16777215 512 state1575 = state1576 := by
  decide +kernel

def state1577 : State := ⟨1614849,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1576 : steps 16777215 512 state1576 = state1577 := by
  decide +kernel

def state1578 : State := ⟨1615873,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1577 : steps 16777215 512 state1577 = state1578 := by
  decide +kernel

def state1579 : State := ⟨1616897,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1578 : steps 16777215 512 state1578 = state1579 := by
  decide +kernel

def state1580 : State := ⟨1617921,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1579 : steps 16777215 512 state1579 = state1580 := by
  decide +kernel

def state1581 : State := ⟨1618945,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1580 : steps 16777215 512 state1580 = state1581 := by
  decide +kernel

def state1582 : State := ⟨1619969,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1581 : steps 16777215 512 state1581 = state1582 := by
  decide +kernel

def state1583 : State := ⟨1620993,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1582 : steps 16777215 512 state1582 = state1583 := by
  decide +kernel

def state1584 : State := ⟨1622017,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1583 : steps 16777215 512 state1583 = state1584 := by
  decide +kernel

def state1585 : State := ⟨1623041,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1584 : steps 16777215 512 state1584 = state1585 := by
  decide +kernel

def state1586 : State := ⟨1624065,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1585 : steps 16777215 512 state1585 = state1586 := by
  decide +kernel

def state1587 : State := ⟨1625089,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1586 : steps 16777215 512 state1586 = state1587 := by
  decide +kernel

def state1588 : State := ⟨1626113,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1587 : steps 16777215 512 state1587 = state1588 := by
  decide +kernel

def state1589 : State := ⟨1627137,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1588 : steps 16777215 512 state1588 = state1589 := by
  decide +kernel

def state1590 : State := ⟨1628161,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1589 : steps 16777215 512 state1589 = state1590 := by
  decide +kernel

def state1591 : State := ⟨1629185,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1590 : steps 16777215 512 state1590 = state1591 := by
  decide +kernel

def state1592 : State := ⟨1630209,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1591 : steps 16777215 512 state1591 = state1592 := by
  decide +kernel

def state1593 : State := ⟨1631233,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1592 : steps 16777215 512 state1592 = state1593 := by
  decide +kernel

def state1594 : State := ⟨1632257,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1593 : steps 16777215 512 state1593 = state1594 := by
  decide +kernel

def state1595 : State := ⟨1633281,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1594 : steps 16777215 512 state1594 = state1595 := by
  decide +kernel

def state1596 : State := ⟨1634305,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1595 : steps 16777215 512 state1595 = state1596 := by
  decide +kernel

def state1597 : State := ⟨1635329,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1596 : steps 16777215 512 state1596 = state1597 := by
  decide +kernel

def state1598 : State := ⟨1636353,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1597 : steps 16777215 512 state1597 = state1598 := by
  decide +kernel

def state1599 : State := ⟨1637377,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1598 : steps 16777215 512 state1598 = state1599 := by
  decide +kernel

def state1600 : State := ⟨1638401,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1599 : steps 16777215 512 state1599 = state1600 := by
  decide +kernel

def state1601 : State := ⟨1639425,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1600 : steps 16777215 512 state1600 = state1601 := by
  decide +kernel

def state1602 : State := ⟨1640449,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1601 : steps 16777215 512 state1601 = state1602 := by
  decide +kernel

def state1603 : State := ⟨1641473,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1602 : steps 16777215 512 state1602 = state1603 := by
  decide +kernel

def state1604 : State := ⟨1642497,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1603 : steps 16777215 512 state1603 = state1604 := by
  decide +kernel

def state1605 : State := ⟨1643521,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1604 : steps 16777215 512 state1604 = state1605 := by
  decide +kernel

def state1606 : State := ⟨1644545,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1605 : steps 16777215 512 state1605 = state1606 := by
  decide +kernel

def state1607 : State := ⟨1645569,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1606 : steps 16777215 512 state1606 = state1607 := by
  decide +kernel

def state1608 : State := ⟨1646593,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1607 : steps 16777215 512 state1607 = state1608 := by
  decide +kernel

def state1609 : State := ⟨1647617,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1608 : steps 16777215 512 state1608 = state1609 := by
  decide +kernel

def state1610 : State := ⟨1648641,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1609 : steps 16777215 512 state1609 = state1610 := by
  decide +kernel

def state1611 : State := ⟨1649665,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1610 : steps 16777215 512 state1610 = state1611 := by
  decide +kernel

def state1612 : State := ⟨1650689,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1611 : steps 16777215 512 state1611 = state1612 := by
  decide +kernel

def state1613 : State := ⟨1651713,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1612 : steps 16777215 512 state1612 = state1613 := by
  decide +kernel

def state1614 : State := ⟨1652737,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1613 : steps 16777215 512 state1613 = state1614 := by
  decide +kernel

def state1615 : State := ⟨1653761,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1614 : steps 16777215 512 state1614 = state1615 := by
  decide +kernel

def state1616 : State := ⟨1654785,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1615 : steps 16777215 512 state1615 = state1616 := by
  decide +kernel

def state1617 : State := ⟨1655809,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1616 : steps 16777215 512 state1616 = state1617 := by
  decide +kernel

def state1618 : State := ⟨1656833,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1617 : steps 16777215 512 state1617 = state1618 := by
  decide +kernel

def state1619 : State := ⟨1657857,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1618 : steps 16777215 512 state1618 = state1619 := by
  decide +kernel

def state1620 : State := ⟨1658881,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1619 : steps 16777215 512 state1619 = state1620 := by
  decide +kernel

def state1621 : State := ⟨1659905,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1620 : steps 16777215 512 state1620 = state1621 := by
  decide +kernel

def state1622 : State := ⟨1660929,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1621 : steps 16777215 512 state1621 = state1622 := by
  decide +kernel

def state1623 : State := ⟨1661953,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1622 : steps 16777215 512 state1622 = state1623 := by
  decide +kernel

def state1624 : State := ⟨1662977,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1623 : steps 16777215 512 state1623 = state1624 := by
  decide +kernel

def state1625 : State := ⟨1664001,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1624 : steps 16777215 512 state1624 = state1625 := by
  decide +kernel

def state1626 : State := ⟨1665025,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1625 : steps 16777215 512 state1625 = state1626 := by
  decide +kernel

def state1627 : State := ⟨1666049,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1626 : steps 16777215 512 state1626 = state1627 := by
  decide +kernel

def state1628 : State := ⟨1667073,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1627 : steps 16777215 512 state1627 = state1628 := by
  decide +kernel

def state1629 : State := ⟨1668097,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1628 : steps 16777215 512 state1628 = state1629 := by
  decide +kernel

def state1630 : State := ⟨1669121,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1629 : steps 16777215 512 state1629 = state1630 := by
  decide +kernel

def state1631 : State := ⟨1670145,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1630 : steps 16777215 512 state1630 = state1631 := by
  decide +kernel

def state1632 : State := ⟨1671169,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1631 : steps 16777215 512 state1631 = state1632 := by
  decide +kernel

def state1633 : State := ⟨1672193,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1632 : steps 16777215 512 state1632 = state1633 := by
  decide +kernel

def state1634 : State := ⟨1673217,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1633 : steps 16777215 512 state1633 = state1634 := by
  decide +kernel

def state1635 : State := ⟨1674241,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1634 : steps 16777215 512 state1634 = state1635 := by
  decide +kernel

def state1636 : State := ⟨1675265,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1635 : steps 16777215 512 state1635 = state1636 := by
  decide +kernel

def state1637 : State := ⟨1676289,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1636 : steps 16777215 512 state1636 = state1637 := by
  decide +kernel

def state1638 : State := ⟨1677313,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1637 : steps 16777215 512 state1637 = state1638 := by
  decide +kernel

def state1639 : State := ⟨1678337,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1638 : steps 16777215 512 state1638 = state1639 := by
  decide +kernel

def state1640 : State := ⟨1679361,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1639 : steps 16777215 512 state1639 = state1640 := by
  decide +kernel

def state1641 : State := ⟨1680385,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1640 : steps 16777215 512 state1640 = state1641 := by
  decide +kernel

def state1642 : State := ⟨1681409,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1641 : steps 16777215 512 state1641 = state1642 := by
  decide +kernel

def state1643 : State := ⟨1682433,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1642 : steps 16777215 512 state1642 = state1643 := by
  decide +kernel

def state1644 : State := ⟨1683457,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1643 : steps 16777215 512 state1643 = state1644 := by
  decide +kernel

def state1645 : State := ⟨1684481,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1644 : steps 16777215 512 state1644 = state1645 := by
  decide +kernel

def state1646 : State := ⟨1685505,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1645 : steps 16777215 512 state1645 = state1646 := by
  decide +kernel

def state1647 : State := ⟨1686529,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1646 : steps 16777215 512 state1646 = state1647 := by
  decide +kernel

def state1648 : State := ⟨1687553,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1647 : steps 16777215 512 state1647 = state1648 := by
  decide +kernel

def state1649 : State := ⟨1688577,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1648 : steps 16777215 512 state1648 = state1649 := by
  decide +kernel

def state1650 : State := ⟨1689601,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1649 : steps 16777215 512 state1649 = state1650 := by
  decide +kernel

def state1651 : State := ⟨1690625,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1650 : steps 16777215 512 state1650 = state1651 := by
  decide +kernel

def state1652 : State := ⟨1691649,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1651 : steps 16777215 512 state1651 = state1652 := by
  decide +kernel

def state1653 : State := ⟨1692673,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1652 : steps 16777215 512 state1652 = state1653 := by
  decide +kernel

def state1654 : State := ⟨1693697,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1653 : steps 16777215 512 state1653 = state1654 := by
  decide +kernel

def state1655 : State := ⟨1694721,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1654 : steps 16777215 512 state1654 = state1655 := by
  decide +kernel

def state1656 : State := ⟨1695745,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1655 : steps 16777215 512 state1655 = state1656 := by
  decide +kernel

def state1657 : State := ⟨1696769,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1656 : steps 16777215 512 state1656 = state1657 := by
  decide +kernel

def state1658 : State := ⟨1697793,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1657 : steps 16777215 512 state1657 = state1658 := by
  decide +kernel

def state1659 : State := ⟨1698817,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1658 : steps 16777215 512 state1658 = state1659 := by
  decide +kernel

def state1660 : State := ⟨1699841,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1659 : steps 16777215 512 state1659 = state1660 := by
  decide +kernel

def state1661 : State := ⟨1700865,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1660 : steps 16777215 512 state1660 = state1661 := by
  decide +kernel

def state1662 : State := ⟨1701889,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1661 : steps 16777215 512 state1661 = state1662 := by
  decide +kernel

def state1663 : State := ⟨1702913,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1662 : steps 16777215 512 state1662 = state1663 := by
  decide +kernel

def state1664 : State := ⟨1703937,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1663 : steps 16777215 512 state1663 = state1664 := by
  decide +kernel

def state1665 : State := ⟨1704961,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1664 : steps 16777215 512 state1664 = state1665 := by
  decide +kernel

def state1666 : State := ⟨1705985,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1665 : steps 16777215 512 state1665 = state1666 := by
  decide +kernel

def state1667 : State := ⟨1707009,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1666 : steps 16777215 512 state1666 = state1667 := by
  decide +kernel

def state1668 : State := ⟨1708033,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1667 : steps 16777215 512 state1667 = state1668 := by
  decide +kernel

def state1669 : State := ⟨1709057,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1668 : steps 16777215 512 state1668 = state1669 := by
  decide +kernel

def state1670 : State := ⟨1710081,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1669 : steps 16777215 512 state1669 = state1670 := by
  decide +kernel

def state1671 : State := ⟨1711105,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1670 : steps 16777215 512 state1670 = state1671 := by
  decide +kernel

def state1672 : State := ⟨1712129,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1671 : steps 16777215 512 state1671 = state1672 := by
  decide +kernel

def state1673 : State := ⟨1713153,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1672 : steps 16777215 512 state1672 = state1673 := by
  decide +kernel

def state1674 : State := ⟨1714177,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1673 : steps 16777215 512 state1673 = state1674 := by
  decide +kernel

def state1675 : State := ⟨1715201,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1674 : steps 16777215 512 state1674 = state1675 := by
  decide +kernel

def state1676 : State := ⟨1716225,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1675 : steps 16777215 512 state1675 = state1676 := by
  decide +kernel

def state1677 : State := ⟨1717249,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1676 : steps 16777215 512 state1676 = state1677 := by
  decide +kernel

def state1678 : State := ⟨1718273,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1677 : steps 16777215 512 state1677 = state1678 := by
  decide +kernel

def state1679 : State := ⟨1719297,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1678 : steps 16777215 512 state1678 = state1679 := by
  decide +kernel

def state1680 : State := ⟨1720321,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1679 : steps 16777215 512 state1679 = state1680 := by
  decide +kernel

def state1681 : State := ⟨1721345,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1680 : steps 16777215 512 state1680 = state1681 := by
  decide +kernel

def state1682 : State := ⟨1722369,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1681 : steps 16777215 512 state1681 = state1682 := by
  decide +kernel

def state1683 : State := ⟨1723393,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1682 : steps 16777215 512 state1682 = state1683 := by
  decide +kernel

def state1684 : State := ⟨1724417,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1683 : steps 16777215 512 state1683 = state1684 := by
  decide +kernel

def state1685 : State := ⟨1725441,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1684 : steps 16777215 512 state1684 = state1685 := by
  decide +kernel

def state1686 : State := ⟨1726465,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1685 : steps 16777215 512 state1685 = state1686 := by
  decide +kernel

def state1687 : State := ⟨1727489,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1686 : steps 16777215 512 state1686 = state1687 := by
  decide +kernel

def state1688 : State := ⟨1728513,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1687 : steps 16777215 512 state1687 = state1688 := by
  decide +kernel

def state1689 : State := ⟨1729537,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1688 : steps 16777215 512 state1688 = state1689 := by
  decide +kernel

def state1690 : State := ⟨1730561,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1689 : steps 16777215 512 state1689 = state1690 := by
  decide +kernel

def state1691 : State := ⟨1731585,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1690 : steps 16777215 512 state1690 = state1691 := by
  decide +kernel

def state1692 : State := ⟨1732609,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1691 : steps 16777215 512 state1691 = state1692 := by
  decide +kernel

def state1693 : State := ⟨1733633,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1692 : steps 16777215 512 state1692 = state1693 := by
  decide +kernel

def state1694 : State := ⟨1734657,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1693 : steps 16777215 512 state1693 = state1694 := by
  decide +kernel

def state1695 : State := ⟨1735681,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1694 : steps 16777215 512 state1694 = state1695 := by
  decide +kernel

def state1696 : State := ⟨1736705,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1695 : steps 16777215 512 state1695 = state1696 := by
  decide +kernel

def state1697 : State := ⟨1737729,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1696 : steps 16777215 512 state1696 = state1697 := by
  decide +kernel

def state1698 : State := ⟨1738753,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1697 : steps 16777215 512 state1697 = state1698 := by
  decide +kernel

def state1699 : State := ⟨1739777,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1698 : steps 16777215 512 state1698 = state1699 := by
  decide +kernel

def state1700 : State := ⟨1740801,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1699 : steps 16777215 512 state1699 = state1700 := by
  decide +kernel

def state1701 : State := ⟨1741825,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1700 : steps 16777215 512 state1700 = state1701 := by
  decide +kernel

def state1702 : State := ⟨1742849,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1701 : steps 16777215 512 state1701 = state1702 := by
  decide +kernel

def state1703 : State := ⟨1743873,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1702 : steps 16777215 512 state1702 = state1703 := by
  decide +kernel

def state1704 : State := ⟨1744897,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1703 : steps 16777215 512 state1703 = state1704 := by
  decide +kernel

def state1705 : State := ⟨1745921,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1704 : steps 16777215 512 state1704 = state1705 := by
  decide +kernel

def state1706 : State := ⟨1746945,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1705 : steps 16777215 512 state1705 = state1706 := by
  decide +kernel

def state1707 : State := ⟨1747969,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1706 : steps 16777215 512 state1706 = state1707 := by
  decide +kernel

def state1708 : State := ⟨1748993,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1707 : steps 16777215 512 state1707 = state1708 := by
  decide +kernel

def state1709 : State := ⟨1750017,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1708 : steps 16777215 512 state1708 = state1709 := by
  decide +kernel

def state1710 : State := ⟨1751041,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1709 : steps 16777215 512 state1709 = state1710 := by
  decide +kernel

def state1711 : State := ⟨1752065,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1710 : steps 16777215 512 state1710 = state1711 := by
  decide +kernel

def state1712 : State := ⟨1753089,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1711 : steps 16777215 512 state1711 = state1712 := by
  decide +kernel

def state1713 : State := ⟨1754113,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1712 : steps 16777215 512 state1712 = state1713 := by
  decide +kernel

def state1714 : State := ⟨1755137,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1713 : steps 16777215 512 state1713 = state1714 := by
  decide +kernel

def state1715 : State := ⟨1756161,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1714 : steps 16777215 512 state1714 = state1715 := by
  decide +kernel

def state1716 : State := ⟨1757185,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1715 : steps 16777215 512 state1715 = state1716 := by
  decide +kernel

def state1717 : State := ⟨1758209,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1716 : steps 16777215 512 state1716 = state1717 := by
  decide +kernel

def state1718 : State := ⟨1759233,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1717 : steps 16777215 512 state1717 = state1718 := by
  decide +kernel

def state1719 : State := ⟨1760257,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1718 : steps 16777215 512 state1718 = state1719 := by
  decide +kernel

def state1720 : State := ⟨1761281,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1719 : steps 16777215 512 state1719 = state1720 := by
  decide +kernel

def state1721 : State := ⟨1762305,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1720 : steps 16777215 512 state1720 = state1721 := by
  decide +kernel

def state1722 : State := ⟨1763329,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1721 : steps 16777215 512 state1721 = state1722 := by
  decide +kernel

def state1723 : State := ⟨1764353,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1722 : steps 16777215 512 state1722 = state1723 := by
  decide +kernel

def state1724 : State := ⟨1765377,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1723 : steps 16777215 512 state1723 = state1724 := by
  decide +kernel

def state1725 : State := ⟨1766401,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1724 : steps 16777215 512 state1724 = state1725 := by
  decide +kernel

def state1726 : State := ⟨1767425,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1725 : steps 16777215 512 state1725 = state1726 := by
  decide +kernel

def state1727 : State := ⟨1768449,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1726 : steps 16777215 512 state1726 = state1727 := by
  decide +kernel

def state1728 : State := ⟨1769473,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1727 : steps 16777215 512 state1727 = state1728 := by
  decide +kernel

def state1729 : State := ⟨1770497,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1728 : steps 16777215 512 state1728 = state1729 := by
  decide +kernel

def state1730 : State := ⟨1771521,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1729 : steps 16777215 512 state1729 = state1730 := by
  decide +kernel

def state1731 : State := ⟨1772545,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1730 : steps 16777215 512 state1730 = state1731 := by
  decide +kernel

def state1732 : State := ⟨1773569,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1731 : steps 16777215 512 state1731 = state1732 := by
  decide +kernel

def state1733 : State := ⟨1774593,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1732 : steps 16777215 512 state1732 = state1733 := by
  decide +kernel

def state1734 : State := ⟨1775617,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1733 : steps 16777215 512 state1733 = state1734 := by
  decide +kernel

def state1735 : State := ⟨1776641,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1734 : steps 16777215 512 state1734 = state1735 := by
  decide +kernel

def state1736 : State := ⟨1777665,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1735 : steps 16777215 512 state1735 = state1736 := by
  decide +kernel

def state1737 : State := ⟨1778689,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1736 : steps 16777215 512 state1736 = state1737 := by
  decide +kernel

def state1738 : State := ⟨1779713,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1737 : steps 16777215 512 state1737 = state1738 := by
  decide +kernel

def state1739 : State := ⟨1780737,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1738 : steps 16777215 512 state1738 = state1739 := by
  decide +kernel

def state1740 : State := ⟨1781761,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1739 : steps 16777215 512 state1739 = state1740 := by
  decide +kernel

def state1741 : State := ⟨1782785,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1740 : steps 16777215 512 state1740 = state1741 := by
  decide +kernel

def state1742 : State := ⟨1783809,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1741 : steps 16777215 512 state1741 = state1742 := by
  decide +kernel

def state1743 : State := ⟨1784833,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1742 : steps 16777215 512 state1742 = state1743 := by
  decide +kernel

def state1744 : State := ⟨1785857,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1743 : steps 16777215 512 state1743 = state1744 := by
  decide +kernel

def state1745 : State := ⟨1786881,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1744 : steps 16777215 512 state1744 = state1745 := by
  decide +kernel

def state1746 : State := ⟨1787905,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1745 : steps 16777215 512 state1745 = state1746 := by
  decide +kernel

def state1747 : State := ⟨1788929,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1746 : steps 16777215 512 state1746 = state1747 := by
  decide +kernel

def state1748 : State := ⟨1789953,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1747 : steps 16777215 512 state1747 = state1748 := by
  decide +kernel

def state1749 : State := ⟨1790977,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1748 : steps 16777215 512 state1748 = state1749 := by
  decide +kernel

def state1750 : State := ⟨1792001,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1749 : steps 16777215 512 state1749 = state1750 := by
  decide +kernel

def state1751 : State := ⟨1793025,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1750 : steps 16777215 512 state1750 = state1751 := by
  decide +kernel

def state1752 : State := ⟨1794049,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1751 : steps 16777215 512 state1751 = state1752 := by
  decide +kernel

def state1753 : State := ⟨1795073,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1752 : steps 16777215 512 state1752 = state1753 := by
  decide +kernel

def state1754 : State := ⟨1796097,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1753 : steps 16777215 512 state1753 = state1754 := by
  decide +kernel

def state1755 : State := ⟨1797121,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1754 : steps 16777215 512 state1754 = state1755 := by
  decide +kernel

def state1756 : State := ⟨1798145,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1755 : steps 16777215 512 state1755 = state1756 := by
  decide +kernel

def state1757 : State := ⟨1799169,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1756 : steps 16777215 512 state1756 = state1757 := by
  decide +kernel

def state1758 : State := ⟨1800193,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1757 : steps 16777215 512 state1757 = state1758 := by
  decide +kernel

def state1759 : State := ⟨1801217,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1758 : steps 16777215 512 state1758 = state1759 := by
  decide +kernel

def state1760 : State := ⟨1802241,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1759 : steps 16777215 512 state1759 = state1760 := by
  decide +kernel

def state1761 : State := ⟨1803265,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1760 : steps 16777215 512 state1760 = state1761 := by
  decide +kernel

def state1762 : State := ⟨1804289,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1761 : steps 16777215 512 state1761 = state1762 := by
  decide +kernel

def state1763 : State := ⟨1805313,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1762 : steps 16777215 512 state1762 = state1763 := by
  decide +kernel

def state1764 : State := ⟨1806337,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1763 : steps 16777215 512 state1763 = state1764 := by
  decide +kernel

def state1765 : State := ⟨1807361,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1764 : steps 16777215 512 state1764 = state1765 := by
  decide +kernel

def state1766 : State := ⟨1808385,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1765 : steps 16777215 512 state1765 = state1766 := by
  decide +kernel

def state1767 : State := ⟨1809409,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1766 : steps 16777215 512 state1766 = state1767 := by
  decide +kernel

def state1768 : State := ⟨1810433,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1767 : steps 16777215 512 state1767 = state1768 := by
  decide +kernel

def state1769 : State := ⟨1811457,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1768 : steps 16777215 512 state1768 = state1769 := by
  decide +kernel

def state1770 : State := ⟨1812481,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1769 : steps 16777215 512 state1769 = state1770 := by
  decide +kernel

def state1771 : State := ⟨1813505,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1770 : steps 16777215 512 state1770 = state1771 := by
  decide +kernel

def state1772 : State := ⟨1814529,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1771 : steps 16777215 512 state1771 = state1772 := by
  decide +kernel

def state1773 : State := ⟨1815553,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1772 : steps 16777215 512 state1772 = state1773 := by
  decide +kernel

def state1774 : State := ⟨1816577,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1773 : steps 16777215 512 state1773 = state1774 := by
  decide +kernel

def state1775 : State := ⟨1817601,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1774 : steps 16777215 512 state1774 = state1775 := by
  decide +kernel

def state1776 : State := ⟨1818625,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1775 : steps 16777215 512 state1775 = state1776 := by
  decide +kernel

def state1777 : State := ⟨1819649,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1776 : steps 16777215 512 state1776 = state1777 := by
  decide +kernel

def state1778 : State := ⟨1820673,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1777 : steps 16777215 512 state1777 = state1778 := by
  decide +kernel

def state1779 : State := ⟨1821697,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1778 : steps 16777215 512 state1778 = state1779 := by
  decide +kernel

def state1780 : State := ⟨1822721,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1779 : steps 16777215 512 state1779 = state1780 := by
  decide +kernel

def state1781 : State := ⟨1823745,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1780 : steps 16777215 512 state1780 = state1781 := by
  decide +kernel

def state1782 : State := ⟨1824769,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1781 : steps 16777215 512 state1781 = state1782 := by
  decide +kernel

def state1783 : State := ⟨1825793,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1782 : steps 16777215 512 state1782 = state1783 := by
  decide +kernel

def state1784 : State := ⟨1826817,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1783 : steps 16777215 512 state1783 = state1784 := by
  decide +kernel

def state1785 : State := ⟨1827841,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1784 : steps 16777215 512 state1784 = state1785 := by
  decide +kernel

def state1786 : State := ⟨1828865,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1785 : steps 16777215 512 state1785 = state1786 := by
  decide +kernel

def state1787 : State := ⟨1829889,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1786 : steps 16777215 512 state1786 = state1787 := by
  decide +kernel

def state1788 : State := ⟨1830913,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1787 : steps 16777215 512 state1787 = state1788 := by
  decide +kernel

def state1789 : State := ⟨1831937,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1788 : steps 16777215 512 state1788 = state1789 := by
  decide +kernel

def state1790 : State := ⟨1832961,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1789 : steps 16777215 512 state1789 = state1790 := by
  decide +kernel

def state1791 : State := ⟨1833985,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1790 : steps 16777215 512 state1790 = state1791 := by
  decide +kernel

def state1792 : State := ⟨1835009,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1791 : steps 16777215 512 state1791 = state1792 := by
  decide +kernel

def state1793 : State := ⟨1836033,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1792 : steps 16777215 512 state1792 = state1793 := by
  decide +kernel

def state1794 : State := ⟨1837057,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1793 : steps 16777215 512 state1793 = state1794 := by
  decide +kernel

def state1795 : State := ⟨1838081,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1794 : steps 16777215 512 state1794 = state1795 := by
  decide +kernel

def state1796 : State := ⟨1839105,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1795 : steps 16777215 512 state1795 = state1796 := by
  decide +kernel

def state1797 : State := ⟨1840129,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1796 : steps 16777215 512 state1796 = state1797 := by
  decide +kernel

def state1798 : State := ⟨1841153,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1797 : steps 16777215 512 state1797 = state1798 := by
  decide +kernel

def state1799 : State := ⟨1842177,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1798 : steps 16777215 512 state1798 = state1799 := by
  decide +kernel

def state1800 : State := ⟨1843201,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1799 : steps 16777215 512 state1799 = state1800 := by
  decide +kernel

def state1801 : State := ⟨1844225,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1800 : steps 16777215 512 state1800 = state1801 := by
  decide +kernel

def state1802 : State := ⟨1845249,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1801 : steps 16777215 512 state1801 = state1802 := by
  decide +kernel

def state1803 : State := ⟨1846273,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1802 : steps 16777215 512 state1802 = state1803 := by
  decide +kernel

def state1804 : State := ⟨1847297,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1803 : steps 16777215 512 state1803 = state1804 := by
  decide +kernel

def state1805 : State := ⟨1848321,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1804 : steps 16777215 512 state1804 = state1805 := by
  decide +kernel

def state1806 : State := ⟨1849345,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1805 : steps 16777215 512 state1805 = state1806 := by
  decide +kernel

def state1807 : State := ⟨1850369,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1806 : steps 16777215 512 state1806 = state1807 := by
  decide +kernel

def state1808 : State := ⟨1851393,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1807 : steps 16777215 512 state1807 = state1808 := by
  decide +kernel

def state1809 : State := ⟨1852417,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1808 : steps 16777215 512 state1808 = state1809 := by
  decide +kernel

def state1810 : State := ⟨1853441,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1809 : steps 16777215 512 state1809 = state1810 := by
  decide +kernel

def state1811 : State := ⟨1854465,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1810 : steps 16777215 512 state1810 = state1811 := by
  decide +kernel

def state1812 : State := ⟨1855489,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1811 : steps 16777215 512 state1811 = state1812 := by
  decide +kernel

def state1813 : State := ⟨1856513,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1812 : steps 16777215 512 state1812 = state1813 := by
  decide +kernel

def state1814 : State := ⟨1857537,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1813 : steps 16777215 512 state1813 = state1814 := by
  decide +kernel

def state1815 : State := ⟨1858561,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1814 : steps 16777215 512 state1814 = state1815 := by
  decide +kernel

def state1816 : State := ⟨1859585,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1815 : steps 16777215 512 state1815 = state1816 := by
  decide +kernel

def state1817 : State := ⟨1860609,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1816 : steps 16777215 512 state1816 = state1817 := by
  decide +kernel

def state1818 : State := ⟨1861633,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1817 : steps 16777215 512 state1817 = state1818 := by
  decide +kernel

def state1819 : State := ⟨1862657,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1818 : steps 16777215 512 state1818 = state1819 := by
  decide +kernel

def state1820 : State := ⟨1863681,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1819 : steps 16777215 512 state1819 = state1820 := by
  decide +kernel

def state1821 : State := ⟨1864705,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1820 : steps 16777215 512 state1820 = state1821 := by
  decide +kernel

def state1822 : State := ⟨1865729,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1821 : steps 16777215 512 state1821 = state1822 := by
  decide +kernel

def state1823 : State := ⟨1866753,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1822 : steps 16777215 512 state1822 = state1823 := by
  decide +kernel

def state1824 : State := ⟨1867777,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1823 : steps 16777215 512 state1823 = state1824 := by
  decide +kernel

def state1825 : State := ⟨1868801,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1824 : steps 16777215 512 state1824 = state1825 := by
  decide +kernel

def state1826 : State := ⟨1869825,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1825 : steps 16777215 512 state1825 = state1826 := by
  decide +kernel

def state1827 : State := ⟨1870849,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1826 : steps 16777215 512 state1826 = state1827 := by
  decide +kernel

def state1828 : State := ⟨1871873,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1827 : steps 16777215 512 state1827 = state1828 := by
  decide +kernel

def state1829 : State := ⟨1872897,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1828 : steps 16777215 512 state1828 = state1829 := by
  decide +kernel

def state1830 : State := ⟨1873921,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1829 : steps 16777215 512 state1829 = state1830 := by
  decide +kernel

def state1831 : State := ⟨1874945,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1830 : steps 16777215 512 state1830 = state1831 := by
  decide +kernel

def state1832 : State := ⟨1875969,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1831 : steps 16777215 512 state1831 = state1832 := by
  decide +kernel

def state1833 : State := ⟨1876993,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1832 : steps 16777215 512 state1832 = state1833 := by
  decide +kernel

def state1834 : State := ⟨1878017,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1833 : steps 16777215 512 state1833 = state1834 := by
  decide +kernel

def state1835 : State := ⟨1879041,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1834 : steps 16777215 512 state1834 = state1835 := by
  decide +kernel

def state1836 : State := ⟨1880065,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1835 : steps 16777215 512 state1835 = state1836 := by
  decide +kernel

def state1837 : State := ⟨1881089,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1836 : steps 16777215 512 state1836 = state1837 := by
  decide +kernel

def state1838 : State := ⟨1882113,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1837 : steps 16777215 512 state1837 = state1838 := by
  decide +kernel

def state1839 : State := ⟨1883137,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1838 : steps 16777215 512 state1838 = state1839 := by
  decide +kernel

def state1840 : State := ⟨1884161,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1839 : steps 16777215 512 state1839 = state1840 := by
  decide +kernel

def state1841 : State := ⟨1885185,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1840 : steps 16777215 512 state1840 = state1841 := by
  decide +kernel

def state1842 : State := ⟨1886209,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1841 : steps 16777215 512 state1841 = state1842 := by
  decide +kernel

def state1843 : State := ⟨1887233,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1842 : steps 16777215 512 state1842 = state1843 := by
  decide +kernel

def state1844 : State := ⟨1888257,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1843 : steps 16777215 512 state1843 = state1844 := by
  decide +kernel

def state1845 : State := ⟨1889281,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1844 : steps 16777215 512 state1844 = state1845 := by
  decide +kernel

def state1846 : State := ⟨1890305,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1845 : steps 16777215 512 state1845 = state1846 := by
  decide +kernel

def state1847 : State := ⟨1891329,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1846 : steps 16777215 512 state1846 = state1847 := by
  decide +kernel

def state1848 : State := ⟨1892353,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1847 : steps 16777215 512 state1847 = state1848 := by
  decide +kernel

def state1849 : State := ⟨1893377,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1848 : steps 16777215 512 state1848 = state1849 := by
  decide +kernel

def state1850 : State := ⟨1894401,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1849 : steps 16777215 512 state1849 = state1850 := by
  decide +kernel

def state1851 : State := ⟨1895425,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1850 : steps 16777215 512 state1850 = state1851 := by
  decide +kernel

def state1852 : State := ⟨1896449,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1851 : steps 16777215 512 state1851 = state1852 := by
  decide +kernel

def state1853 : State := ⟨1897473,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1852 : steps 16777215 512 state1852 = state1853 := by
  decide +kernel

def state1854 : State := ⟨1898497,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1853 : steps 16777215 512 state1853 = state1854 := by
  decide +kernel

def state1855 : State := ⟨1899521,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1854 : steps 16777215 512 state1854 = state1855 := by
  decide +kernel

def state1856 : State := ⟨1900545,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1855 : steps 16777215 512 state1855 = state1856 := by
  decide +kernel

def state1857 : State := ⟨1901569,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1856 : steps 16777215 512 state1856 = state1857 := by
  decide +kernel

def state1858 : State := ⟨1902593,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1857 : steps 16777215 512 state1857 = state1858 := by
  decide +kernel

def state1859 : State := ⟨1903617,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1858 : steps 16777215 512 state1858 = state1859 := by
  decide +kernel

def state1860 : State := ⟨1904641,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1859 : steps 16777215 512 state1859 = state1860 := by
  decide +kernel

def state1861 : State := ⟨1905665,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1860 : steps 16777215 512 state1860 = state1861 := by
  decide +kernel

def state1862 : State := ⟨1906689,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1861 : steps 16777215 512 state1861 = state1862 := by
  decide +kernel

def state1863 : State := ⟨1907713,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1862 : steps 16777215 512 state1862 = state1863 := by
  decide +kernel

def state1864 : State := ⟨1908737,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1863 : steps 16777215 512 state1863 = state1864 := by
  decide +kernel

def state1865 : State := ⟨1909761,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1864 : steps 16777215 512 state1864 = state1865 := by
  decide +kernel

def state1866 : State := ⟨1910785,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1865 : steps 16777215 512 state1865 = state1866 := by
  decide +kernel

def state1867 : State := ⟨1911809,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1866 : steps 16777215 512 state1866 = state1867 := by
  decide +kernel

def state1868 : State := ⟨1912833,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1867 : steps 16777215 512 state1867 = state1868 := by
  decide +kernel

def state1869 : State := ⟨1913857,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1868 : steps 16777215 512 state1868 = state1869 := by
  decide +kernel

def state1870 : State := ⟨1914881,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1869 : steps 16777215 512 state1869 = state1870 := by
  decide +kernel

def state1871 : State := ⟨1915905,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1870 : steps 16777215 512 state1870 = state1871 := by
  decide +kernel

def state1872 : State := ⟨1916929,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1871 : steps 16777215 512 state1871 = state1872 := by
  decide +kernel

def state1873 : State := ⟨1917953,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1872 : steps 16777215 512 state1872 = state1873 := by
  decide +kernel

def state1874 : State := ⟨1918977,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1873 : steps 16777215 512 state1873 = state1874 := by
  decide +kernel

def state1875 : State := ⟨1920001,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1874 : steps 16777215 512 state1874 = state1875 := by
  decide +kernel

def state1876 : State := ⟨1921025,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1875 : steps 16777215 512 state1875 = state1876 := by
  decide +kernel

def state1877 : State := ⟨1922049,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1876 : steps 16777215 512 state1876 = state1877 := by
  decide +kernel

def state1878 : State := ⟨1923073,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1877 : steps 16777215 512 state1877 = state1878 := by
  decide +kernel

def state1879 : State := ⟨1924097,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1878 : steps 16777215 512 state1878 = state1879 := by
  decide +kernel

def state1880 : State := ⟨1925121,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1879 : steps 16777215 512 state1879 = state1880 := by
  decide +kernel

def state1881 : State := ⟨1926145,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1880 : steps 16777215 512 state1880 = state1881 := by
  decide +kernel

def state1882 : State := ⟨1927169,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1881 : steps 16777215 512 state1881 = state1882 := by
  decide +kernel

def state1883 : State := ⟨1928193,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1882 : steps 16777215 512 state1882 = state1883 := by
  decide +kernel

def state1884 : State := ⟨1929217,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1883 : steps 16777215 512 state1883 = state1884 := by
  decide +kernel

def state1885 : State := ⟨1930241,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1884 : steps 16777215 512 state1884 = state1885 := by
  decide +kernel

def state1886 : State := ⟨1931265,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1885 : steps 16777215 512 state1885 = state1886 := by
  decide +kernel

def state1887 : State := ⟨1932289,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1886 : steps 16777215 512 state1886 = state1887 := by
  decide +kernel

def state1888 : State := ⟨1933313,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1887 : steps 16777215 512 state1887 = state1888 := by
  decide +kernel

def state1889 : State := ⟨1934337,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1888 : steps 16777215 512 state1888 = state1889 := by
  decide +kernel

def state1890 : State := ⟨1935361,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1889 : steps 16777215 512 state1889 = state1890 := by
  decide +kernel

def state1891 : State := ⟨1936385,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1890 : steps 16777215 512 state1890 = state1891 := by
  decide +kernel

def state1892 : State := ⟨1937409,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1891 : steps 16777215 512 state1891 = state1892 := by
  decide +kernel

def state1893 : State := ⟨1938433,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1892 : steps 16777215 512 state1892 = state1893 := by
  decide +kernel

def state1894 : State := ⟨1939457,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1893 : steps 16777215 512 state1893 = state1894 := by
  decide +kernel

def state1895 : State := ⟨1940481,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1894 : steps 16777215 512 state1894 = state1895 := by
  decide +kernel

def state1896 : State := ⟨1941505,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1895 : steps 16777215 512 state1895 = state1896 := by
  decide +kernel

def state1897 : State := ⟨1942529,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1896 : steps 16777215 512 state1896 = state1897 := by
  decide +kernel

def state1898 : State := ⟨1943553,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1897 : steps 16777215 512 state1897 = state1898 := by
  decide +kernel

def state1899 : State := ⟨1944577,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1898 : steps 16777215 512 state1898 = state1899 := by
  decide +kernel

def state1900 : State := ⟨1945601,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1899 : steps 16777215 512 state1899 = state1900 := by
  decide +kernel

def state1901 : State := ⟨1946625,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1900 : steps 16777215 512 state1900 = state1901 := by
  decide +kernel

def state1902 : State := ⟨1947649,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1901 : steps 16777215 512 state1901 = state1902 := by
  decide +kernel

def state1903 : State := ⟨1948673,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1902 : steps 16777215 512 state1902 = state1903 := by
  decide +kernel

def state1904 : State := ⟨1949697,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1903 : steps 16777215 512 state1903 = state1904 := by
  decide +kernel

def state1905 : State := ⟨1950721,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1904 : steps 16777215 512 state1904 = state1905 := by
  decide +kernel

def state1906 : State := ⟨1951745,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1905 : steps 16777215 512 state1905 = state1906 := by
  decide +kernel

def state1907 : State := ⟨1952769,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1906 : steps 16777215 512 state1906 = state1907 := by
  decide +kernel

def state1908 : State := ⟨1953793,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1907 : steps 16777215 512 state1907 = state1908 := by
  decide +kernel

def state1909 : State := ⟨1954817,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1908 : steps 16777215 512 state1908 = state1909 := by
  decide +kernel

def state1910 : State := ⟨1955841,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1909 : steps 16777215 512 state1909 = state1910 := by
  decide +kernel

def state1911 : State := ⟨1956865,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1910 : steps 16777215 512 state1910 = state1911 := by
  decide +kernel

def state1912 : State := ⟨1957889,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1911 : steps 16777215 512 state1911 = state1912 := by
  decide +kernel

def state1913 : State := ⟨1958913,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1912 : steps 16777215 512 state1912 = state1913 := by
  decide +kernel

def state1914 : State := ⟨1959937,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1913 : steps 16777215 512 state1913 = state1914 := by
  decide +kernel

def state1915 : State := ⟨1960961,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1914 : steps 16777215 512 state1914 = state1915 := by
  decide +kernel

def state1916 : State := ⟨1961985,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1915 : steps 16777215 512 state1915 = state1916 := by
  decide +kernel

def state1917 : State := ⟨1963009,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1916 : steps 16777215 512 state1916 = state1917 := by
  decide +kernel

def state1918 : State := ⟨1964033,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1917 : steps 16777215 512 state1917 = state1918 := by
  decide +kernel

def state1919 : State := ⟨1965057,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1918 : steps 16777215 512 state1918 = state1919 := by
  decide +kernel

def state1920 : State := ⟨1966081,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1919 : steps 16777215 512 state1919 = state1920 := by
  decide +kernel

def state1921 : State := ⟨1967105,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1920 : steps 16777215 512 state1920 = state1921 := by
  decide +kernel

def state1922 : State := ⟨1968129,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1921 : steps 16777215 512 state1921 = state1922 := by
  decide +kernel

def state1923 : State := ⟨1969153,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1922 : steps 16777215 512 state1922 = state1923 := by
  decide +kernel

def state1924 : State := ⟨1970177,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1923 : steps 16777215 512 state1923 = state1924 := by
  decide +kernel

def state1925 : State := ⟨1971201,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1924 : steps 16777215 512 state1924 = state1925 := by
  decide +kernel

def state1926 : State := ⟨1972225,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1925 : steps 16777215 512 state1925 = state1926 := by
  decide +kernel

def state1927 : State := ⟨1973249,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1926 : steps 16777215 512 state1926 = state1927 := by
  decide +kernel

def state1928 : State := ⟨1974273,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1927 : steps 16777215 512 state1927 = state1928 := by
  decide +kernel

def state1929 : State := ⟨1975297,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1928 : steps 16777215 512 state1928 = state1929 := by
  decide +kernel

def state1930 : State := ⟨1976321,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1929 : steps 16777215 512 state1929 = state1930 := by
  decide +kernel

def state1931 : State := ⟨1977345,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1930 : steps 16777215 512 state1930 = state1931 := by
  decide +kernel

def state1932 : State := ⟨1978369,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1931 : steps 16777215 512 state1931 = state1932 := by
  decide +kernel

def state1933 : State := ⟨1979393,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1932 : steps 16777215 512 state1932 = state1933 := by
  decide +kernel

def state1934 : State := ⟨1980417,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1933 : steps 16777215 512 state1933 = state1934 := by
  decide +kernel

def state1935 : State := ⟨1981441,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1934 : steps 16777215 512 state1934 = state1935 := by
  decide +kernel

def state1936 : State := ⟨1982465,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1935 : steps 16777215 512 state1935 = state1936 := by
  decide +kernel

def state1937 : State := ⟨1983489,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1936 : steps 16777215 512 state1936 = state1937 := by
  decide +kernel

def state1938 : State := ⟨1984513,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1937 : steps 16777215 512 state1937 = state1938 := by
  decide +kernel

def state1939 : State := ⟨1985537,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1938 : steps 16777215 512 state1938 = state1939 := by
  decide +kernel

def state1940 : State := ⟨1986561,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1939 : steps 16777215 512 state1939 = state1940 := by
  decide +kernel

def state1941 : State := ⟨1987585,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1940 : steps 16777215 512 state1940 = state1941 := by
  decide +kernel

def state1942 : State := ⟨1988609,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1941 : steps 16777215 512 state1941 = state1942 := by
  decide +kernel

def state1943 : State := ⟨1989633,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1942 : steps 16777215 512 state1942 = state1943 := by
  decide +kernel

def state1944 : State := ⟨1990657,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1943 : steps 16777215 512 state1943 = state1944 := by
  decide +kernel

def state1945 : State := ⟨1991681,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1944 : steps 16777215 512 state1944 = state1945 := by
  decide +kernel

def state1946 : State := ⟨1992705,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1945 : steps 16777215 512 state1945 = state1946 := by
  decide +kernel

def state1947 : State := ⟨1993729,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1946 : steps 16777215 512 state1946 = state1947 := by
  decide +kernel

def state1948 : State := ⟨1994753,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1947 : steps 16777215 512 state1947 = state1948 := by
  decide +kernel

def state1949 : State := ⟨1995777,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1948 : steps 16777215 512 state1948 = state1949 := by
  decide +kernel

def state1950 : State := ⟨1996801,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1949 : steps 16777215 512 state1949 = state1950 := by
  decide +kernel

def state1951 : State := ⟨1997825,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1950 : steps 16777215 512 state1950 = state1951 := by
  decide +kernel

def state1952 : State := ⟨1998849,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1951 : steps 16777215 512 state1951 = state1952 := by
  decide +kernel

def state1953 : State := ⟨1999873,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1952 : steps 16777215 512 state1952 = state1953 := by
  decide +kernel

def state1954 : State := ⟨2000897,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1953 : steps 16777215 512 state1953 = state1954 := by
  decide +kernel

def state1955 : State := ⟨2001921,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1954 : steps 16777215 512 state1954 = state1955 := by
  decide +kernel

def state1956 : State := ⟨2002945,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1955 : steps 16777215 512 state1955 = state1956 := by
  decide +kernel

def state1957 : State := ⟨2003969,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1956 : steps 16777215 512 state1956 = state1957 := by
  decide +kernel

def state1958 : State := ⟨2004993,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1957 : steps 16777215 512 state1957 = state1958 := by
  decide +kernel

def state1959 : State := ⟨2006017,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1958 : steps 16777215 512 state1958 = state1959 := by
  decide +kernel

def state1960 : State := ⟨2007041,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1959 : steps 16777215 512 state1959 = state1960 := by
  decide +kernel

def state1961 : State := ⟨2008065,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1960 : steps 16777215 512 state1960 = state1961 := by
  decide +kernel

def state1962 : State := ⟨2009089,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1961 : steps 16777215 512 state1961 = state1962 := by
  decide +kernel

def state1963 : State := ⟨2010113,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1962 : steps 16777215 512 state1962 = state1963 := by
  decide +kernel

def state1964 : State := ⟨2011137,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1963 : steps 16777215 512 state1963 = state1964 := by
  decide +kernel

def state1965 : State := ⟨2012161,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1964 : steps 16777215 512 state1964 = state1965 := by
  decide +kernel

def state1966 : State := ⟨2013185,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1965 : steps 16777215 512 state1965 = state1966 := by
  decide +kernel

def state1967 : State := ⟨2014209,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1966 : steps 16777215 512 state1966 = state1967 := by
  decide +kernel

def state1968 : State := ⟨2015233,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1967 : steps 16777215 512 state1967 = state1968 := by
  decide +kernel

def state1969 : State := ⟨2016257,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1968 : steps 16777215 512 state1968 = state1969 := by
  decide +kernel

def state1970 : State := ⟨2017281,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1969 : steps 16777215 512 state1969 = state1970 := by
  decide +kernel

def state1971 : State := ⟨2018305,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1970 : steps 16777215 512 state1970 = state1971 := by
  decide +kernel

def state1972 : State := ⟨2019329,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1971 : steps 16777215 512 state1971 = state1972 := by
  decide +kernel

def state1973 : State := ⟨2020353,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1972 : steps 16777215 512 state1972 = state1973 := by
  decide +kernel

def state1974 : State := ⟨2021377,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1973 : steps 16777215 512 state1973 = state1974 := by
  decide +kernel

def state1975 : State := ⟨2022401,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1974 : steps 16777215 512 state1974 = state1975 := by
  decide +kernel

def state1976 : State := ⟨2023425,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1975 : steps 16777215 512 state1975 = state1976 := by
  decide +kernel

def state1977 : State := ⟨2024449,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1976 : steps 16777215 512 state1976 = state1977 := by
  decide +kernel

def state1978 : State := ⟨2025473,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1977 : steps 16777215 512 state1977 = state1978 := by
  decide +kernel

def state1979 : State := ⟨2026497,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1978 : steps 16777215 512 state1978 = state1979 := by
  decide +kernel

def state1980 : State := ⟨2027521,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1979 : steps 16777215 512 state1979 = state1980 := by
  decide +kernel

def state1981 : State := ⟨2028545,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1980 : steps 16777215 512 state1980 = state1981 := by
  decide +kernel

def state1982 : State := ⟨2029569,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1981 : steps 16777215 512 state1981 = state1982 := by
  decide +kernel

def state1983 : State := ⟨2030593,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1982 : steps 16777215 512 state1982 = state1983 := by
  decide +kernel

def state1984 : State := ⟨2031617,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1983 : steps 16777215 512 state1983 = state1984 := by
  decide +kernel

def state1985 : State := ⟨2032641,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1984 : steps 16777215 512 state1984 = state1985 := by
  decide +kernel

def state1986 : State := ⟨2033665,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1985 : steps 16777215 512 state1985 = state1986 := by
  decide +kernel

def state1987 : State := ⟨2034689,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1986 : steps 16777215 512 state1986 = state1987 := by
  decide +kernel

def state1988 : State := ⟨2035713,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1987 : steps 16777215 512 state1987 = state1988 := by
  decide +kernel

def state1989 : State := ⟨2036737,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1988 : steps 16777215 512 state1988 = state1989 := by
  decide +kernel

def state1990 : State := ⟨2037761,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1989 : steps 16777215 512 state1989 = state1990 := by
  decide +kernel

def state1991 : State := ⟨2038785,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1990 : steps 16777215 512 state1990 = state1991 := by
  decide +kernel

def state1992 : State := ⟨2039809,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1991 : steps 16777215 512 state1991 = state1992 := by
  decide +kernel

def state1993 : State := ⟨2040833,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1992 : steps 16777215 512 state1992 = state1993 := by
  decide +kernel

def state1994 : State := ⟨2041857,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1993 : steps 16777215 512 state1993 = state1994 := by
  decide +kernel

def state1995 : State := ⟨2042881,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1994 : steps 16777215 512 state1994 = state1995 := by
  decide +kernel

def state1996 : State := ⟨2043905,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1995 : steps 16777215 512 state1995 = state1996 := by
  decide +kernel

def state1997 : State := ⟨2044929,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1996 : steps 16777215 512 state1996 = state1997 := by
  decide +kernel

def state1998 : State := ⟨2045953,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1997 : steps 16777215 512 state1997 = state1998 := by
  decide +kernel

def state1999 : State := ⟨2046977,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1998 : steps 16777215 512 state1998 = state1999 := by
  decide +kernel

def state2000 : State := ⟨2048001,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block1999 : steps 16777215 512 state1999 = state2000 := by
  decide +kernel

def state2001 : State := ⟨2049025,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2000 : steps 16777215 512 state2000 = state2001 := by
  decide +kernel

def state2002 : State := ⟨2050049,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2001 : steps 16777215 512 state2001 = state2002 := by
  decide +kernel

def state2003 : State := ⟨2051073,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2002 : steps 16777215 512 state2002 = state2003 := by
  decide +kernel

def state2004 : State := ⟨2052097,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2003 : steps 16777215 512 state2003 = state2004 := by
  decide +kernel

def state2005 : State := ⟨2053121,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2004 : steps 16777215 512 state2004 = state2005 := by
  decide +kernel

def state2006 : State := ⟨2054145,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2005 : steps 16777215 512 state2005 = state2006 := by
  decide +kernel

def state2007 : State := ⟨2055169,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2006 : steps 16777215 512 state2006 = state2007 := by
  decide +kernel

def state2008 : State := ⟨2056193,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2007 : steps 16777215 512 state2007 = state2008 := by
  decide +kernel

def state2009 : State := ⟨2057217,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2008 : steps 16777215 512 state2008 = state2009 := by
  decide +kernel

def state2010 : State := ⟨2058241,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2009 : steps 16777215 512 state2009 = state2010 := by
  decide +kernel

def state2011 : State := ⟨2059265,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2010 : steps 16777215 512 state2010 = state2011 := by
  decide +kernel

def state2012 : State := ⟨2060289,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2011 : steps 16777215 512 state2011 = state2012 := by
  decide +kernel

def state2013 : State := ⟨2061313,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2012 : steps 16777215 512 state2012 = state2013 := by
  decide +kernel

def state2014 : State := ⟨2062337,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2013 : steps 16777215 512 state2013 = state2014 := by
  decide +kernel

def state2015 : State := ⟨2063361,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2014 : steps 16777215 512 state2014 = state2015 := by
  decide +kernel

def state2016 : State := ⟨2064385,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2015 : steps 16777215 512 state2015 = state2016 := by
  decide +kernel

def state2017 : State := ⟨2065409,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2016 : steps 16777215 512 state2016 = state2017 := by
  decide +kernel

def state2018 : State := ⟨2066433,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2017 : steps 16777215 512 state2017 = state2018 := by
  decide +kernel

def state2019 : State := ⟨2067457,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2018 : steps 16777215 512 state2018 = state2019 := by
  decide +kernel

def state2020 : State := ⟨2068481,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2019 : steps 16777215 512 state2019 = state2020 := by
  decide +kernel

def state2021 : State := ⟨2069505,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2020 : steps 16777215 512 state2020 = state2021 := by
  decide +kernel

def state2022 : State := ⟨2070529,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2021 : steps 16777215 512 state2021 = state2022 := by
  decide +kernel

def state2023 : State := ⟨2071553,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2022 : steps 16777215 512 state2022 = state2023 := by
  decide +kernel

def state2024 : State := ⟨2072577,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2023 : steps 16777215 512 state2023 = state2024 := by
  decide +kernel

def state2025 : State := ⟨2073601,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2024 : steps 16777215 512 state2024 = state2025 := by
  decide +kernel

def state2026 : State := ⟨2074625,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2025 : steps 16777215 512 state2025 = state2026 := by
  decide +kernel

def state2027 : State := ⟨2075649,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2026 : steps 16777215 512 state2026 = state2027 := by
  decide +kernel

def state2028 : State := ⟨2076673,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2027 : steps 16777215 512 state2027 = state2028 := by
  decide +kernel

def state2029 : State := ⟨2077697,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2028 : steps 16777215 512 state2028 = state2029 := by
  decide +kernel

def state2030 : State := ⟨2078721,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2029 : steps 16777215 512 state2029 = state2030 := by
  decide +kernel

def state2031 : State := ⟨2079745,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2030 : steps 16777215 512 state2030 = state2031 := by
  decide +kernel

def state2032 : State := ⟨2080769,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2031 : steps 16777215 512 state2031 = state2032 := by
  decide +kernel

def state2033 : State := ⟨2081793,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2032 : steps 16777215 512 state2032 = state2033 := by
  decide +kernel

def state2034 : State := ⟨2082817,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2033 : steps 16777215 512 state2033 = state2034 := by
  decide +kernel

def state2035 : State := ⟨2083841,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2034 : steps 16777215 512 state2034 = state2035 := by
  decide +kernel

def state2036 : State := ⟨2084865,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2035 : steps 16777215 512 state2035 = state2036 := by
  decide +kernel

def state2037 : State := ⟨2085889,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2036 : steps 16777215 512 state2036 = state2037 := by
  decide +kernel

def state2038 : State := ⟨2086913,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2037 : steps 16777215 512 state2037 = state2038 := by
  decide +kernel

def state2039 : State := ⟨2087937,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2038 : steps 16777215 512 state2038 = state2039 := by
  decide +kernel

def state2040 : State := ⟨2088961,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2039 : steps 16777215 512 state2039 = state2040 := by
  decide +kernel

def state2041 : State := ⟨2089985,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2040 : steps 16777215 512 state2040 = state2041 := by
  decide +kernel

def state2042 : State := ⟨2091009,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2041 : steps 16777215 512 state2041 = state2042 := by
  decide +kernel

def state2043 : State := ⟨2092033,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2042 : steps 16777215 512 state2042 = state2043 := by
  decide +kernel

def state2044 : State := ⟨2093057,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2043 : steps 16777215 512 state2043 = state2044 := by
  decide +kernel

def state2045 : State := ⟨2094081,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2044 : steps 16777215 512 state2044 = state2045 := by
  decide +kernel

def state2046 : State := ⟨2095105,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2045 : steps 16777215 512 state2045 = state2046 := by
  decide +kernel

def state2047 : State := ⟨2096129,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2046 : steps 16777215 512 state2046 = state2047 := by
  decide +kernel

def state2048 : State := ⟨2097153,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2047 : steps 16777215 512 state2047 = state2048 := by
  decide +kernel

def state2049 : State := ⟨2098177,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2048 : steps 16777215 512 state2048 = state2049 := by
  decide +kernel

def state2050 : State := ⟨2099201,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2049 : steps 16777215 512 state2049 = state2050 := by
  decide +kernel

def state2051 : State := ⟨2100225,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2050 : steps 16777215 512 state2050 = state2051 := by
  decide +kernel

def state2052 : State := ⟨2101249,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2051 : steps 16777215 512 state2051 = state2052 := by
  decide +kernel

def state2053 : State := ⟨2102273,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2052 : steps 16777215 512 state2052 = state2053 := by
  decide +kernel

def state2054 : State := ⟨2103297,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2053 : steps 16777215 512 state2053 = state2054 := by
  decide +kernel

def state2055 : State := ⟨2104321,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2054 : steps 16777215 512 state2054 = state2055 := by
  decide +kernel

def state2056 : State := ⟨2105345,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2055 : steps 16777215 512 state2055 = state2056 := by
  decide +kernel

def state2057 : State := ⟨2106369,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2056 : steps 16777215 512 state2056 = state2057 := by
  decide +kernel

def state2058 : State := ⟨2107393,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2057 : steps 16777215 512 state2057 = state2058 := by
  decide +kernel

def state2059 : State := ⟨2108417,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2058 : steps 16777215 512 state2058 = state2059 := by
  decide +kernel

def state2060 : State := ⟨2109441,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2059 : steps 16777215 512 state2059 = state2060 := by
  decide +kernel

def state2061 : State := ⟨2110465,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2060 : steps 16777215 512 state2060 = state2061 := by
  decide +kernel

def state2062 : State := ⟨2111489,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2061 : steps 16777215 512 state2061 = state2062 := by
  decide +kernel

def state2063 : State := ⟨2112513,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2062 : steps 16777215 512 state2062 = state2063 := by
  decide +kernel

def state2064 : State := ⟨2113537,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2063 : steps 16777215 512 state2063 = state2064 := by
  decide +kernel

def state2065 : State := ⟨2114561,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2064 : steps 16777215 512 state2064 = state2065 := by
  decide +kernel

def state2066 : State := ⟨2115585,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2065 : steps 16777215 512 state2065 = state2066 := by
  decide +kernel

def state2067 : State := ⟨2116609,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2066 : steps 16777215 512 state2066 = state2067 := by
  decide +kernel

def state2068 : State := ⟨2117633,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2067 : steps 16777215 512 state2067 = state2068 := by
  decide +kernel

def state2069 : State := ⟨2118657,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2068 : steps 16777215 512 state2068 = state2069 := by
  decide +kernel

def state2070 : State := ⟨2119681,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2069 : steps 16777215 512 state2069 = state2070 := by
  decide +kernel

def state2071 : State := ⟨2120705,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2070 : steps 16777215 512 state2070 = state2071 := by
  decide +kernel

def state2072 : State := ⟨2121729,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2071 : steps 16777215 512 state2071 = state2072 := by
  decide +kernel

def state2073 : State := ⟨2122753,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2072 : steps 16777215 512 state2072 = state2073 := by
  decide +kernel

def state2074 : State := ⟨2123777,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2073 : steps 16777215 512 state2073 = state2074 := by
  decide +kernel

def state2075 : State := ⟨2124801,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2074 : steps 16777215 512 state2074 = state2075 := by
  decide +kernel

def state2076 : State := ⟨2125825,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2075 : steps 16777215 512 state2075 = state2076 := by
  decide +kernel

def state2077 : State := ⟨2126849,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2076 : steps 16777215 512 state2076 = state2077 := by
  decide +kernel

def state2078 : State := ⟨2127873,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2077 : steps 16777215 512 state2077 = state2078 := by
  decide +kernel

def state2079 : State := ⟨2128897,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2078 : steps 16777215 512 state2078 = state2079 := by
  decide +kernel

def state2080 : State := ⟨2129921,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2079 : steps 16777215 512 state2079 = state2080 := by
  decide +kernel

def state2081 : State := ⟨2130945,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2080 : steps 16777215 512 state2080 = state2081 := by
  decide +kernel

def state2082 : State := ⟨2131969,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2081 : steps 16777215 512 state2081 = state2082 := by
  decide +kernel

def state2083 : State := ⟨2132993,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2082 : steps 16777215 512 state2082 = state2083 := by
  decide +kernel

def state2084 : State := ⟨2134017,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2083 : steps 16777215 512 state2083 = state2084 := by
  decide +kernel

def state2085 : State := ⟨2135041,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2084 : steps 16777215 512 state2084 = state2085 := by
  decide +kernel

def state2086 : State := ⟨2136065,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2085 : steps 16777215 512 state2085 = state2086 := by
  decide +kernel

def state2087 : State := ⟨2137089,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2086 : steps 16777215 512 state2086 = state2087 := by
  decide +kernel

def state2088 : State := ⟨2138113,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2087 : steps 16777215 512 state2087 = state2088 := by
  decide +kernel

def state2089 : State := ⟨2139137,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2088 : steps 16777215 512 state2088 = state2089 := by
  decide +kernel

def state2090 : State := ⟨2140161,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2089 : steps 16777215 512 state2089 = state2090 := by
  decide +kernel

def state2091 : State := ⟨2141185,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2090 : steps 16777215 512 state2090 = state2091 := by
  decide +kernel

def state2092 : State := ⟨2142209,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2091 : steps 16777215 512 state2091 = state2092 := by
  decide +kernel

def state2093 : State := ⟨2143233,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2092 : steps 16777215 512 state2092 = state2093 := by
  decide +kernel

def state2094 : State := ⟨2144257,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2093 : steps 16777215 512 state2093 = state2094 := by
  decide +kernel

def state2095 : State := ⟨2145281,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2094 : steps 16777215 512 state2094 = state2095 := by
  decide +kernel

def state2096 : State := ⟨2146305,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2095 : steps 16777215 512 state2095 = state2096 := by
  decide +kernel

def state2097 : State := ⟨2147329,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2096 : steps 16777215 512 state2096 = state2097 := by
  decide +kernel

def state2098 : State := ⟨2148353,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2097 : steps 16777215 512 state2097 = state2098 := by
  decide +kernel

def state2099 : State := ⟨2149377,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2098 : steps 16777215 512 state2098 = state2099 := by
  decide +kernel

def state2100 : State := ⟨2150401,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2099 : steps 16777215 512 state2099 = state2100 := by
  decide +kernel

def state2101 : State := ⟨2151425,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2100 : steps 16777215 512 state2100 = state2101 := by
  decide +kernel

def state2102 : State := ⟨2152449,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2101 : steps 16777215 512 state2101 = state2102 := by
  decide +kernel

def state2103 : State := ⟨2153473,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2102 : steps 16777215 512 state2102 = state2103 := by
  decide +kernel

def state2104 : State := ⟨2154497,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2103 : steps 16777215 512 state2103 = state2104 := by
  decide +kernel

def state2105 : State := ⟨2155521,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2104 : steps 16777215 512 state2104 = state2105 := by
  decide +kernel

def state2106 : State := ⟨2156545,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2105 : steps 16777215 512 state2105 = state2106 := by
  decide +kernel

def state2107 : State := ⟨2157569,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2106 : steps 16777215 512 state2106 = state2107 := by
  decide +kernel

def state2108 : State := ⟨2158593,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2107 : steps 16777215 512 state2107 = state2108 := by
  decide +kernel

def state2109 : State := ⟨2159617,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2108 : steps 16777215 512 state2108 = state2109 := by
  decide +kernel

def state2110 : State := ⟨2160641,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2109 : steps 16777215 512 state2109 = state2110 := by
  decide +kernel

def state2111 : State := ⟨2161665,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2110 : steps 16777215 512 state2110 = state2111 := by
  decide +kernel

def state2112 : State := ⟨2162689,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2111 : steps 16777215 512 state2111 = state2112 := by
  decide +kernel

def state2113 : State := ⟨2163713,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2112 : steps 16777215 512 state2112 = state2113 := by
  decide +kernel

def state2114 : State := ⟨2164737,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2113 : steps 16777215 512 state2113 = state2114 := by
  decide +kernel

def state2115 : State := ⟨2165761,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2114 : steps 16777215 512 state2114 = state2115 := by
  decide +kernel

def state2116 : State := ⟨2166785,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2115 : steps 16777215 512 state2115 = state2116 := by
  decide +kernel

def state2117 : State := ⟨2167809,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2116 : steps 16777215 512 state2116 = state2117 := by
  decide +kernel

def state2118 : State := ⟨2168833,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2117 : steps 16777215 512 state2117 = state2118 := by
  decide +kernel

def state2119 : State := ⟨2169857,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2118 : steps 16777215 512 state2118 = state2119 := by
  decide +kernel

def state2120 : State := ⟨2170881,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2119 : steps 16777215 512 state2119 = state2120 := by
  decide +kernel

def state2121 : State := ⟨2171905,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2120 : steps 16777215 512 state2120 = state2121 := by
  decide +kernel

def state2122 : State := ⟨2172929,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2121 : steps 16777215 512 state2121 = state2122 := by
  decide +kernel

def state2123 : State := ⟨2173953,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2122 : steps 16777215 512 state2122 = state2123 := by
  decide +kernel

def state2124 : State := ⟨2174977,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2123 : steps 16777215 512 state2123 = state2124 := by
  decide +kernel

def state2125 : State := ⟨2176001,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2124 : steps 16777215 512 state2124 = state2125 := by
  decide +kernel

def state2126 : State := ⟨2177025,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2125 : steps 16777215 512 state2125 = state2126 := by
  decide +kernel

def state2127 : State := ⟨2178049,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2126 : steps 16777215 512 state2126 = state2127 := by
  decide +kernel

def state2128 : State := ⟨2179073,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2127 : steps 16777215 512 state2127 = state2128 := by
  decide +kernel

def state2129 : State := ⟨2180097,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2128 : steps 16777215 512 state2128 = state2129 := by
  decide +kernel

def state2130 : State := ⟨2181121,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2129 : steps 16777215 512 state2129 = state2130 := by
  decide +kernel

def state2131 : State := ⟨2182145,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2130 : steps 16777215 512 state2130 = state2131 := by
  decide +kernel

def state2132 : State := ⟨2183169,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2131 : steps 16777215 512 state2131 = state2132 := by
  decide +kernel

def state2133 : State := ⟨2184193,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2132 : steps 16777215 512 state2132 = state2133 := by
  decide +kernel

def state2134 : State := ⟨2185217,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2133 : steps 16777215 512 state2133 = state2134 := by
  decide +kernel

def state2135 : State := ⟨2186241,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2134 : steps 16777215 512 state2134 = state2135 := by
  decide +kernel

def state2136 : State := ⟨2187265,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2135 : steps 16777215 512 state2135 = state2136 := by
  decide +kernel

def state2137 : State := ⟨2188289,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2136 : steps 16777215 512 state2136 = state2137 := by
  decide +kernel

def state2138 : State := ⟨2189313,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2137 : steps 16777215 512 state2137 = state2138 := by
  decide +kernel

def state2139 : State := ⟨2190337,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2138 : steps 16777215 512 state2138 = state2139 := by
  decide +kernel

def state2140 : State := ⟨2191361,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2139 : steps 16777215 512 state2139 = state2140 := by
  decide +kernel

def state2141 : State := ⟨2192385,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2140 : steps 16777215 512 state2140 = state2141 := by
  decide +kernel

def state2142 : State := ⟨2193409,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2141 : steps 16777215 512 state2141 = state2142 := by
  decide +kernel

def state2143 : State := ⟨2194433,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2142 : steps 16777215 512 state2142 = state2143 := by
  decide +kernel

def state2144 : State := ⟨2195457,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2143 : steps 16777215 512 state2143 = state2144 := by
  decide +kernel

def state2145 : State := ⟨2196481,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2144 : steps 16777215 512 state2144 = state2145 := by
  decide +kernel

def state2146 : State := ⟨2197505,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2145 : steps 16777215 512 state2145 = state2146 := by
  decide +kernel

def state2147 : State := ⟨2198529,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2146 : steps 16777215 512 state2146 = state2147 := by
  decide +kernel

def state2148 : State := ⟨2199553,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2147 : steps 16777215 512 state2147 = state2148 := by
  decide +kernel

def state2149 : State := ⟨2200577,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2148 : steps 16777215 512 state2148 = state2149 := by
  decide +kernel

def state2150 : State := ⟨2201601,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2149 : steps 16777215 512 state2149 = state2150 := by
  decide +kernel

def state2151 : State := ⟨2202625,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2150 : steps 16777215 512 state2150 = state2151 := by
  decide +kernel

def state2152 : State := ⟨2203649,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2151 : steps 16777215 512 state2151 = state2152 := by
  decide +kernel

def state2153 : State := ⟨2204673,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2152 : steps 16777215 512 state2152 = state2153 := by
  decide +kernel

def state2154 : State := ⟨2205697,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2153 : steps 16777215 512 state2153 = state2154 := by
  decide +kernel

def state2155 : State := ⟨2206721,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2154 : steps 16777215 512 state2154 = state2155 := by
  decide +kernel

def state2156 : State := ⟨2207745,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2155 : steps 16777215 512 state2155 = state2156 := by
  decide +kernel

def state2157 : State := ⟨2208769,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2156 : steps 16777215 512 state2156 = state2157 := by
  decide +kernel

def state2158 : State := ⟨2209793,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2157 : steps 16777215 512 state2157 = state2158 := by
  decide +kernel

def state2159 : State := ⟨2210817,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2158 : steps 16777215 512 state2158 = state2159 := by
  decide +kernel

def state2160 : State := ⟨2211841,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2159 : steps 16777215 512 state2159 = state2160 := by
  decide +kernel

def state2161 : State := ⟨2212865,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2160 : steps 16777215 512 state2160 = state2161 := by
  decide +kernel

def state2162 : State := ⟨2213889,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2161 : steps 16777215 512 state2161 = state2162 := by
  decide +kernel

def state2163 : State := ⟨2214913,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2162 : steps 16777215 512 state2162 = state2163 := by
  decide +kernel

def state2164 : State := ⟨2215937,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2163 : steps 16777215 512 state2163 = state2164 := by
  decide +kernel

def state2165 : State := ⟨2216961,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2164 : steps 16777215 512 state2164 = state2165 := by
  decide +kernel

def state2166 : State := ⟨2217985,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2165 : steps 16777215 512 state2165 = state2166 := by
  decide +kernel

def state2167 : State := ⟨2219009,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2166 : steps 16777215 512 state2166 = state2167 := by
  decide +kernel

def state2168 : State := ⟨2220033,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2167 : steps 16777215 512 state2167 = state2168 := by
  decide +kernel

def state2169 : State := ⟨2221057,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2168 : steps 16777215 512 state2168 = state2169 := by
  decide +kernel

def state2170 : State := ⟨2222081,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2169 : steps 16777215 512 state2169 = state2170 := by
  decide +kernel

def state2171 : State := ⟨2223105,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2170 : steps 16777215 512 state2170 = state2171 := by
  decide +kernel

def state2172 : State := ⟨2224129,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2171 : steps 16777215 512 state2171 = state2172 := by
  decide +kernel

def state2173 : State := ⟨2225153,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2172 : steps 16777215 512 state2172 = state2173 := by
  decide +kernel

def state2174 : State := ⟨2226177,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2173 : steps 16777215 512 state2173 = state2174 := by
  decide +kernel

def state2175 : State := ⟨2227201,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2174 : steps 16777215 512 state2174 = state2175 := by
  decide +kernel

def state2176 : State := ⟨2228225,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2175 : steps 16777215 512 state2175 = state2176 := by
  decide +kernel

def state2177 : State := ⟨2229249,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2176 : steps 16777215 512 state2176 = state2177 := by
  decide +kernel

def state2178 : State := ⟨2230273,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2177 : steps 16777215 512 state2177 = state2178 := by
  decide +kernel

def state2179 : State := ⟨2231297,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2178 : steps 16777215 512 state2178 = state2179 := by
  decide +kernel

def state2180 : State := ⟨2232321,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2179 : steps 16777215 512 state2179 = state2180 := by
  decide +kernel

def state2181 : State := ⟨2233345,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2180 : steps 16777215 512 state2180 = state2181 := by
  decide +kernel

def state2182 : State := ⟨2234369,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2181 : steps 16777215 512 state2181 = state2182 := by
  decide +kernel

def state2183 : State := ⟨2235393,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2182 : steps 16777215 512 state2182 = state2183 := by
  decide +kernel

def state2184 : State := ⟨2236417,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2183 : steps 16777215 512 state2183 = state2184 := by
  decide +kernel

def state2185 : State := ⟨2237441,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2184 : steps 16777215 512 state2184 = state2185 := by
  decide +kernel

def state2186 : State := ⟨2238465,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2185 : steps 16777215 512 state2185 = state2186 := by
  decide +kernel

def state2187 : State := ⟨2239489,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2186 : steps 16777215 512 state2186 = state2187 := by
  decide +kernel

def state2188 : State := ⟨2240513,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2187 : steps 16777215 512 state2187 = state2188 := by
  decide +kernel

def state2189 : State := ⟨2241537,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2188 : steps 16777215 512 state2188 = state2189 := by
  decide +kernel

def state2190 : State := ⟨2242561,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2189 : steps 16777215 512 state2189 = state2190 := by
  decide +kernel

def state2191 : State := ⟨2243585,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2190 : steps 16777215 512 state2190 = state2191 := by
  decide +kernel

def state2192 : State := ⟨2244609,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2191 : steps 16777215 512 state2191 = state2192 := by
  decide +kernel

def state2193 : State := ⟨2245633,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2192 : steps 16777215 512 state2192 = state2193 := by
  decide +kernel

def state2194 : State := ⟨2246657,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2193 : steps 16777215 512 state2193 = state2194 := by
  decide +kernel

def state2195 : State := ⟨2247681,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2194 : steps 16777215 512 state2194 = state2195 := by
  decide +kernel

def state2196 : State := ⟨2248705,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2195 : steps 16777215 512 state2195 = state2196 := by
  decide +kernel

def state2197 : State := ⟨2249729,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2196 : steps 16777215 512 state2196 = state2197 := by
  decide +kernel

def state2198 : State := ⟨2250753,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2197 : steps 16777215 512 state2197 = state2198 := by
  decide +kernel

def state2199 : State := ⟨2251777,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2198 : steps 16777215 512 state2198 = state2199 := by
  decide +kernel

def state2200 : State := ⟨2252801,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2199 : steps 16777215 512 state2199 = state2200 := by
  decide +kernel

def state2201 : State := ⟨2253825,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2200 : steps 16777215 512 state2200 = state2201 := by
  decide +kernel

def state2202 : State := ⟨2254849,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2201 : steps 16777215 512 state2201 = state2202 := by
  decide +kernel

def state2203 : State := ⟨2255873,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2202 : steps 16777215 512 state2202 = state2203 := by
  decide +kernel

def state2204 : State := ⟨2256897,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2203 : steps 16777215 512 state2203 = state2204 := by
  decide +kernel

def state2205 : State := ⟨2257921,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2204 : steps 16777215 512 state2204 = state2205 := by
  decide +kernel

def state2206 : State := ⟨2258945,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2205 : steps 16777215 512 state2205 = state2206 := by
  decide +kernel

def state2207 : State := ⟨2259969,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2206 : steps 16777215 512 state2206 = state2207 := by
  decide +kernel

def state2208 : State := ⟨2260993,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2207 : steps 16777215 512 state2207 = state2208 := by
  decide +kernel

def state2209 : State := ⟨2262017,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2208 : steps 16777215 512 state2208 = state2209 := by
  decide +kernel

def state2210 : State := ⟨2263041,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2209 : steps 16777215 512 state2209 = state2210 := by
  decide +kernel

def state2211 : State := ⟨2264065,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2210 : steps 16777215 512 state2210 = state2211 := by
  decide +kernel

def state2212 : State := ⟨2265089,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2211 : steps 16777215 512 state2211 = state2212 := by
  decide +kernel

def state2213 : State := ⟨2266113,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2212 : steps 16777215 512 state2212 = state2213 := by
  decide +kernel

def state2214 : State := ⟨2267137,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2213 : steps 16777215 512 state2213 = state2214 := by
  decide +kernel

def state2215 : State := ⟨2268161,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2214 : steps 16777215 512 state2214 = state2215 := by
  decide +kernel

def state2216 : State := ⟨2269185,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2215 : steps 16777215 512 state2215 = state2216 := by
  decide +kernel

def state2217 : State := ⟨2270209,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2216 : steps 16777215 512 state2216 = state2217 := by
  decide +kernel

def state2218 : State := ⟨2271233,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2217 : steps 16777215 512 state2217 = state2218 := by
  decide +kernel

def state2219 : State := ⟨2272257,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2218 : steps 16777215 512 state2218 = state2219 := by
  decide +kernel

def state2220 : State := ⟨2273281,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2219 : steps 16777215 512 state2219 = state2220 := by
  decide +kernel

def state2221 : State := ⟨2274305,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2220 : steps 16777215 512 state2220 = state2221 := by
  decide +kernel

def state2222 : State := ⟨2275329,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2221 : steps 16777215 512 state2221 = state2222 := by
  decide +kernel

def state2223 : State := ⟨2276353,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2222 : steps 16777215 512 state2222 = state2223 := by
  decide +kernel

def state2224 : State := ⟨2277377,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2223 : steps 16777215 512 state2223 = state2224 := by
  decide +kernel

def state2225 : State := ⟨2278401,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2224 : steps 16777215 512 state2224 = state2225 := by
  decide +kernel

def state2226 : State := ⟨2279425,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2225 : steps 16777215 512 state2225 = state2226 := by
  decide +kernel

def state2227 : State := ⟨2280449,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2226 : steps 16777215 512 state2226 = state2227 := by
  decide +kernel

def state2228 : State := ⟨2281473,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2227 : steps 16777215 512 state2227 = state2228 := by
  decide +kernel

def state2229 : State := ⟨2282497,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2228 : steps 16777215 512 state2228 = state2229 := by
  decide +kernel

def state2230 : State := ⟨2283521,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2229 : steps 16777215 512 state2229 = state2230 := by
  decide +kernel

def state2231 : State := ⟨2284545,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2230 : steps 16777215 512 state2230 = state2231 := by
  decide +kernel

def state2232 : State := ⟨2285569,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2231 : steps 16777215 512 state2231 = state2232 := by
  decide +kernel

def state2233 : State := ⟨2286593,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2232 : steps 16777215 512 state2232 = state2233 := by
  decide +kernel

def state2234 : State := ⟨2287617,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2233 : steps 16777215 512 state2233 = state2234 := by
  decide +kernel

def state2235 : State := ⟨2288641,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2234 : steps 16777215 512 state2234 = state2235 := by
  decide +kernel

def state2236 : State := ⟨2289665,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2235 : steps 16777215 512 state2235 = state2236 := by
  decide +kernel

def state2237 : State := ⟨2290689,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2236 : steps 16777215 512 state2236 = state2237 := by
  decide +kernel

def state2238 : State := ⟨2291713,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2237 : steps 16777215 512 state2237 = state2238 := by
  decide +kernel

def state2239 : State := ⟨2292737,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2238 : steps 16777215 512 state2238 = state2239 := by
  decide +kernel

def state2240 : State := ⟨2293761,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2239 : steps 16777215 512 state2239 = state2240 := by
  decide +kernel

def state2241 : State := ⟨2294785,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2240 : steps 16777215 512 state2240 = state2241 := by
  decide +kernel

def state2242 : State := ⟨2295809,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2241 : steps 16777215 512 state2241 = state2242 := by
  decide +kernel

def state2243 : State := ⟨2296833,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2242 : steps 16777215 512 state2242 = state2243 := by
  decide +kernel

def state2244 : State := ⟨2297857,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2243 : steps 16777215 512 state2243 = state2244 := by
  decide +kernel

def state2245 : State := ⟨2298881,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2244 : steps 16777215 512 state2244 = state2245 := by
  decide +kernel

def state2246 : State := ⟨2299905,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2245 : steps 16777215 512 state2245 = state2246 := by
  decide +kernel

def state2247 : State := ⟨2300929,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2246 : steps 16777215 512 state2246 = state2247 := by
  decide +kernel

def state2248 : State := ⟨2301953,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2247 : steps 16777215 512 state2247 = state2248 := by
  decide +kernel

def state2249 : State := ⟨2302977,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2248 : steps 16777215 512 state2248 = state2249 := by
  decide +kernel

def state2250 : State := ⟨2304001,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2249 : steps 16777215 512 state2249 = state2250 := by
  decide +kernel

def state2251 : State := ⟨2305025,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2250 : steps 16777215 512 state2250 = state2251 := by
  decide +kernel

def state2252 : State := ⟨2306049,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2251 : steps 16777215 512 state2251 = state2252 := by
  decide +kernel

def state2253 : State := ⟨2307073,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2252 : steps 16777215 512 state2252 = state2253 := by
  decide +kernel

def state2254 : State := ⟨2308097,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2253 : steps 16777215 512 state2253 = state2254 := by
  decide +kernel

def state2255 : State := ⟨2309121,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2254 : steps 16777215 512 state2254 = state2255 := by
  decide +kernel

def state2256 : State := ⟨2310145,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2255 : steps 16777215 512 state2255 = state2256 := by
  decide +kernel

def state2257 : State := ⟨2311169,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2256 : steps 16777215 512 state2256 = state2257 := by
  decide +kernel

def state2258 : State := ⟨2312193,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2257 : steps 16777215 512 state2257 = state2258 := by
  decide +kernel

def state2259 : State := ⟨2313217,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2258 : steps 16777215 512 state2258 = state2259 := by
  decide +kernel

def state2260 : State := ⟨2314241,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2259 : steps 16777215 512 state2259 = state2260 := by
  decide +kernel

def state2261 : State := ⟨2315265,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2260 : steps 16777215 512 state2260 = state2261 := by
  decide +kernel

def state2262 : State := ⟨2316289,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2261 : steps 16777215 512 state2261 = state2262 := by
  decide +kernel

def state2263 : State := ⟨2317313,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2262 : steps 16777215 512 state2262 = state2263 := by
  decide +kernel

def state2264 : State := ⟨2318337,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2263 : steps 16777215 512 state2263 = state2264 := by
  decide +kernel

def state2265 : State := ⟨2319361,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2264 : steps 16777215 512 state2264 = state2265 := by
  decide +kernel

def state2266 : State := ⟨2320385,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2265 : steps 16777215 512 state2265 = state2266 := by
  decide +kernel

def state2267 : State := ⟨2321409,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2266 : steps 16777215 512 state2266 = state2267 := by
  decide +kernel

def state2268 : State := ⟨2322433,3651237489016841771,[2,11,107,197,1621,105143,405373],false⟩
theorem block2267 : steps 16777215 512 state2267 = state2268 := by
  decide +kernel

def state2269 : State := ⟨2323369,1571528514013,[2,11,107,197,1621,105143,405373,2323367],true⟩
theorem block2268 : steps 16777215 512 state2268 = state2269 := by
  decide +kernel

theorem group0 (tail : Nat) :
    finish 16777215 (tail+8192) state0 = finish 16777215 tail state16 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state0, block0]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1, block1]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state2, block2]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state3, block3]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state4, block4]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state5, block5]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state6, block6]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state7, block7]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state8, block8]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state9, block9]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state10, block10]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state11, block11]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state12, block12]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state13, block13]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state14, block14]
  rw [finish_steps 16777215 tail 512 state15, block15]

theorem group1 (tail : Nat) :
    finish 16777215 (tail+8192) state16 = finish 16777215 tail state32 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state16, block16]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state17, block17]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state18, block18]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state19, block19]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state20, block20]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state21, block21]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state22, block22]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state23, block23]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state24, block24]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state25, block25]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state26, block26]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state27, block27]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state28, block28]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state29, block29]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state30, block30]
  rw [finish_steps 16777215 tail 512 state31, block31]

theorem group2 (tail : Nat) :
    finish 16777215 (tail+8192) state32 = finish 16777215 tail state48 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state32, block32]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state33, block33]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state34, block34]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state35, block35]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state36, block36]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state37, block37]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state38, block38]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state39, block39]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state40, block40]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state41, block41]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state42, block42]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state43, block43]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state44, block44]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state45, block45]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state46, block46]
  rw [finish_steps 16777215 tail 512 state47, block47]

theorem group3 (tail : Nat) :
    finish 16777215 (tail+8192) state48 = finish 16777215 tail state64 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state48, block48]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state49, block49]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state50, block50]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state51, block51]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state52, block52]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state53, block53]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state54, block54]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state55, block55]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state56, block56]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state57, block57]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state58, block58]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state59, block59]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state60, block60]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state61, block61]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state62, block62]
  rw [finish_steps 16777215 tail 512 state63, block63]

theorem group4 (tail : Nat) :
    finish 16777215 (tail+8192) state64 = finish 16777215 tail state80 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state64, block64]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state65, block65]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state66, block66]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state67, block67]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state68, block68]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state69, block69]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state70, block70]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state71, block71]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state72, block72]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state73, block73]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state74, block74]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state75, block75]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state76, block76]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state77, block77]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state78, block78]
  rw [finish_steps 16777215 tail 512 state79, block79]

theorem group5 (tail : Nat) :
    finish 16777215 (tail+8192) state80 = finish 16777215 tail state96 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state80, block80]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state81, block81]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state82, block82]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state83, block83]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state84, block84]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state85, block85]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state86, block86]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state87, block87]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state88, block88]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state89, block89]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state90, block90]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state91, block91]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state92, block92]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state93, block93]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state94, block94]
  rw [finish_steps 16777215 tail 512 state95, block95]

theorem group6 (tail : Nat) :
    finish 16777215 (tail+8192) state96 = finish 16777215 tail state112 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state96, block96]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state97, block97]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state98, block98]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state99, block99]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state100, block100]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state101, block101]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state102, block102]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state103, block103]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state104, block104]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state105, block105]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state106, block106]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state107, block107]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state108, block108]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state109, block109]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state110, block110]
  rw [finish_steps 16777215 tail 512 state111, block111]

theorem group7 (tail : Nat) :
    finish 16777215 (tail+8192) state112 = finish 16777215 tail state128 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state112, block112]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state113, block113]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state114, block114]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state115, block115]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state116, block116]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state117, block117]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state118, block118]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state119, block119]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state120, block120]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state121, block121]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state122, block122]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state123, block123]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state124, block124]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state125, block125]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state126, block126]
  rw [finish_steps 16777215 tail 512 state127, block127]

theorem group8 (tail : Nat) :
    finish 16777215 (tail+8192) state128 = finish 16777215 tail state144 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state128, block128]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state129, block129]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state130, block130]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state131, block131]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state132, block132]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state133, block133]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state134, block134]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state135, block135]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state136, block136]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state137, block137]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state138, block138]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state139, block139]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state140, block140]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state141, block141]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state142, block142]
  rw [finish_steps 16777215 tail 512 state143, block143]

theorem group9 (tail : Nat) :
    finish 16777215 (tail+8192) state144 = finish 16777215 tail state160 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state144, block144]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state145, block145]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state146, block146]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state147, block147]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state148, block148]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state149, block149]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state150, block150]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state151, block151]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state152, block152]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state153, block153]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state154, block154]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state155, block155]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state156, block156]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state157, block157]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state158, block158]
  rw [finish_steps 16777215 tail 512 state159, block159]

theorem group10 (tail : Nat) :
    finish 16777215 (tail+8192) state160 = finish 16777215 tail state176 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state160, block160]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state161, block161]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state162, block162]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state163, block163]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state164, block164]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state165, block165]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state166, block166]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state167, block167]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state168, block168]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state169, block169]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state170, block170]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state171, block171]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state172, block172]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state173, block173]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state174, block174]
  rw [finish_steps 16777215 tail 512 state175, block175]

theorem group11 (tail : Nat) :
    finish 16777215 (tail+8192) state176 = finish 16777215 tail state192 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state176, block176]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state177, block177]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state178, block178]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state179, block179]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state180, block180]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state181, block181]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state182, block182]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state183, block183]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state184, block184]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state185, block185]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state186, block186]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state187, block187]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state188, block188]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state189, block189]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state190, block190]
  rw [finish_steps 16777215 tail 512 state191, block191]

theorem group12 (tail : Nat) :
    finish 16777215 (tail+8192) state192 = finish 16777215 tail state208 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state192, block192]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state193, block193]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state194, block194]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state195, block195]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state196, block196]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state197, block197]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state198, block198]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state199, block199]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state200, block200]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state201, block201]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state202, block202]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state203, block203]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state204, block204]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state205, block205]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state206, block206]
  rw [finish_steps 16777215 tail 512 state207, block207]

theorem group13 (tail : Nat) :
    finish 16777215 (tail+8192) state208 = finish 16777215 tail state224 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state208, block208]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state209, block209]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state210, block210]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state211, block211]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state212, block212]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state213, block213]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state214, block214]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state215, block215]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state216, block216]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state217, block217]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state218, block218]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state219, block219]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state220, block220]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state221, block221]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state222, block222]
  rw [finish_steps 16777215 tail 512 state223, block223]

theorem group14 (tail : Nat) :
    finish 16777215 (tail+8192) state224 = finish 16777215 tail state240 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state224, block224]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state225, block225]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state226, block226]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state227, block227]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state228, block228]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state229, block229]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state230, block230]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state231, block231]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state232, block232]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state233, block233]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state234, block234]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state235, block235]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state236, block236]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state237, block237]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state238, block238]
  rw [finish_steps 16777215 tail 512 state239, block239]

theorem group15 (tail : Nat) :
    finish 16777215 (tail+8192) state240 = finish 16777215 tail state256 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state240, block240]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state241, block241]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state242, block242]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state243, block243]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state244, block244]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state245, block245]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state246, block246]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state247, block247]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state248, block248]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state249, block249]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state250, block250]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state251, block251]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state252, block252]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state253, block253]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state254, block254]
  rw [finish_steps 16777215 tail 512 state255, block255]

theorem group16 (tail : Nat) :
    finish 16777215 (tail+8192) state256 = finish 16777215 tail state272 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state256, block256]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state257, block257]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state258, block258]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state259, block259]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state260, block260]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state261, block261]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state262, block262]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state263, block263]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state264, block264]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state265, block265]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state266, block266]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state267, block267]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state268, block268]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state269, block269]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state270, block270]
  rw [finish_steps 16777215 tail 512 state271, block271]

theorem group17 (tail : Nat) :
    finish 16777215 (tail+8192) state272 = finish 16777215 tail state288 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state272, block272]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state273, block273]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state274, block274]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state275, block275]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state276, block276]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state277, block277]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state278, block278]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state279, block279]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state280, block280]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state281, block281]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state282, block282]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state283, block283]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state284, block284]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state285, block285]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state286, block286]
  rw [finish_steps 16777215 tail 512 state287, block287]

theorem group18 (tail : Nat) :
    finish 16777215 (tail+8192) state288 = finish 16777215 tail state304 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state288, block288]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state289, block289]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state290, block290]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state291, block291]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state292, block292]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state293, block293]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state294, block294]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state295, block295]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state296, block296]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state297, block297]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state298, block298]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state299, block299]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state300, block300]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state301, block301]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state302, block302]
  rw [finish_steps 16777215 tail 512 state303, block303]

theorem group19 (tail : Nat) :
    finish 16777215 (tail+8192) state304 = finish 16777215 tail state320 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state304, block304]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state305, block305]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state306, block306]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state307, block307]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state308, block308]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state309, block309]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state310, block310]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state311, block311]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state312, block312]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state313, block313]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state314, block314]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state315, block315]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state316, block316]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state317, block317]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state318, block318]
  rw [finish_steps 16777215 tail 512 state319, block319]

theorem group20 (tail : Nat) :
    finish 16777215 (tail+8192) state320 = finish 16777215 tail state336 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state320, block320]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state321, block321]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state322, block322]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state323, block323]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state324, block324]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state325, block325]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state326, block326]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state327, block327]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state328, block328]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state329, block329]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state330, block330]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state331, block331]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state332, block332]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state333, block333]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state334, block334]
  rw [finish_steps 16777215 tail 512 state335, block335]

theorem group21 (tail : Nat) :
    finish 16777215 (tail+8192) state336 = finish 16777215 tail state352 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state336, block336]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state337, block337]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state338, block338]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state339, block339]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state340, block340]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state341, block341]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state342, block342]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state343, block343]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state344, block344]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state345, block345]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state346, block346]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state347, block347]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state348, block348]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state349, block349]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state350, block350]
  rw [finish_steps 16777215 tail 512 state351, block351]

theorem group22 (tail : Nat) :
    finish 16777215 (tail+8192) state352 = finish 16777215 tail state368 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state352, block352]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state353, block353]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state354, block354]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state355, block355]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state356, block356]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state357, block357]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state358, block358]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state359, block359]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state360, block360]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state361, block361]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state362, block362]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state363, block363]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state364, block364]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state365, block365]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state366, block366]
  rw [finish_steps 16777215 tail 512 state367, block367]

theorem group23 (tail : Nat) :
    finish 16777215 (tail+8192) state368 = finish 16777215 tail state384 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state368, block368]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state369, block369]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state370, block370]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state371, block371]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state372, block372]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state373, block373]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state374, block374]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state375, block375]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state376, block376]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state377, block377]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state378, block378]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state379, block379]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state380, block380]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state381, block381]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state382, block382]
  rw [finish_steps 16777215 tail 512 state383, block383]

theorem group24 (tail : Nat) :
    finish 16777215 (tail+8192) state384 = finish 16777215 tail state400 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state384, block384]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state385, block385]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state386, block386]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state387, block387]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state388, block388]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state389, block389]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state390, block390]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state391, block391]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state392, block392]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state393, block393]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state394, block394]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state395, block395]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state396, block396]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state397, block397]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state398, block398]
  rw [finish_steps 16777215 tail 512 state399, block399]

theorem group25 (tail : Nat) :
    finish 16777215 (tail+8192) state400 = finish 16777215 tail state416 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state400, block400]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state401, block401]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state402, block402]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state403, block403]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state404, block404]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state405, block405]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state406, block406]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state407, block407]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state408, block408]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state409, block409]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state410, block410]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state411, block411]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state412, block412]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state413, block413]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state414, block414]
  rw [finish_steps 16777215 tail 512 state415, block415]

theorem group26 (tail : Nat) :
    finish 16777215 (tail+8192) state416 = finish 16777215 tail state432 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state416, block416]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state417, block417]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state418, block418]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state419, block419]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state420, block420]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state421, block421]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state422, block422]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state423, block423]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state424, block424]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state425, block425]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state426, block426]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state427, block427]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state428, block428]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state429, block429]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state430, block430]
  rw [finish_steps 16777215 tail 512 state431, block431]

theorem group27 (tail : Nat) :
    finish 16777215 (tail+8192) state432 = finish 16777215 tail state448 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state432, block432]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state433, block433]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state434, block434]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state435, block435]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state436, block436]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state437, block437]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state438, block438]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state439, block439]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state440, block440]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state441, block441]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state442, block442]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state443, block443]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state444, block444]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state445, block445]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state446, block446]
  rw [finish_steps 16777215 tail 512 state447, block447]

theorem group28 (tail : Nat) :
    finish 16777215 (tail+8192) state448 = finish 16777215 tail state464 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state448, block448]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state449, block449]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state450, block450]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state451, block451]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state452, block452]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state453, block453]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state454, block454]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state455, block455]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state456, block456]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state457, block457]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state458, block458]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state459, block459]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state460, block460]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state461, block461]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state462, block462]
  rw [finish_steps 16777215 tail 512 state463, block463]

theorem group29 (tail : Nat) :
    finish 16777215 (tail+8192) state464 = finish 16777215 tail state480 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state464, block464]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state465, block465]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state466, block466]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state467, block467]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state468, block468]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state469, block469]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state470, block470]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state471, block471]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state472, block472]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state473, block473]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state474, block474]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state475, block475]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state476, block476]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state477, block477]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state478, block478]
  rw [finish_steps 16777215 tail 512 state479, block479]

theorem group30 (tail : Nat) :
    finish 16777215 (tail+8192) state480 = finish 16777215 tail state496 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state480, block480]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state481, block481]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state482, block482]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state483, block483]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state484, block484]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state485, block485]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state486, block486]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state487, block487]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state488, block488]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state489, block489]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state490, block490]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state491, block491]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state492, block492]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state493, block493]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state494, block494]
  rw [finish_steps 16777215 tail 512 state495, block495]

theorem group31 (tail : Nat) :
    finish 16777215 (tail+8192) state496 = finish 16777215 tail state512 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state496, block496]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state497, block497]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state498, block498]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state499, block499]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state500, block500]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state501, block501]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state502, block502]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state503, block503]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state504, block504]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state505, block505]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state506, block506]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state507, block507]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state508, block508]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state509, block509]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state510, block510]
  rw [finish_steps 16777215 tail 512 state511, block511]

theorem group32 (tail : Nat) :
    finish 16777215 (tail+8192) state512 = finish 16777215 tail state528 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state512, block512]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state513, block513]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state514, block514]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state515, block515]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state516, block516]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state517, block517]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state518, block518]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state519, block519]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state520, block520]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state521, block521]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state522, block522]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state523, block523]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state524, block524]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state525, block525]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state526, block526]
  rw [finish_steps 16777215 tail 512 state527, block527]

theorem group33 (tail : Nat) :
    finish 16777215 (tail+8192) state528 = finish 16777215 tail state544 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state528, block528]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state529, block529]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state530, block530]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state531, block531]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state532, block532]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state533, block533]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state534, block534]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state535, block535]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state536, block536]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state537, block537]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state538, block538]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state539, block539]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state540, block540]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state541, block541]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state542, block542]
  rw [finish_steps 16777215 tail 512 state543, block543]

theorem group34 (tail : Nat) :
    finish 16777215 (tail+8192) state544 = finish 16777215 tail state560 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state544, block544]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state545, block545]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state546, block546]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state547, block547]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state548, block548]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state549, block549]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state550, block550]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state551, block551]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state552, block552]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state553, block553]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state554, block554]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state555, block555]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state556, block556]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state557, block557]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state558, block558]
  rw [finish_steps 16777215 tail 512 state559, block559]

theorem group35 (tail : Nat) :
    finish 16777215 (tail+8192) state560 = finish 16777215 tail state576 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state560, block560]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state561, block561]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state562, block562]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state563, block563]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state564, block564]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state565, block565]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state566, block566]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state567, block567]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state568, block568]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state569, block569]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state570, block570]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state571, block571]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state572, block572]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state573, block573]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state574, block574]
  rw [finish_steps 16777215 tail 512 state575, block575]

theorem group36 (tail : Nat) :
    finish 16777215 (tail+8192) state576 = finish 16777215 tail state592 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state576, block576]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state577, block577]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state578, block578]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state579, block579]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state580, block580]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state581, block581]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state582, block582]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state583, block583]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state584, block584]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state585, block585]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state586, block586]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state587, block587]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state588, block588]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state589, block589]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state590, block590]
  rw [finish_steps 16777215 tail 512 state591, block591]

theorem group37 (tail : Nat) :
    finish 16777215 (tail+8192) state592 = finish 16777215 tail state608 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state592, block592]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state593, block593]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state594, block594]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state595, block595]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state596, block596]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state597, block597]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state598, block598]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state599, block599]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state600, block600]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state601, block601]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state602, block602]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state603, block603]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state604, block604]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state605, block605]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state606, block606]
  rw [finish_steps 16777215 tail 512 state607, block607]

theorem group38 (tail : Nat) :
    finish 16777215 (tail+8192) state608 = finish 16777215 tail state624 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state608, block608]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state609, block609]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state610, block610]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state611, block611]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state612, block612]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state613, block613]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state614, block614]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state615, block615]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state616, block616]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state617, block617]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state618, block618]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state619, block619]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state620, block620]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state621, block621]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state622, block622]
  rw [finish_steps 16777215 tail 512 state623, block623]

theorem group39 (tail : Nat) :
    finish 16777215 (tail+8192) state624 = finish 16777215 tail state640 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state624, block624]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state625, block625]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state626, block626]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state627, block627]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state628, block628]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state629, block629]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state630, block630]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state631, block631]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state632, block632]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state633, block633]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state634, block634]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state635, block635]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state636, block636]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state637, block637]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state638, block638]
  rw [finish_steps 16777215 tail 512 state639, block639]

theorem group40 (tail : Nat) :
    finish 16777215 (tail+8192) state640 = finish 16777215 tail state656 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state640, block640]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state641, block641]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state642, block642]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state643, block643]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state644, block644]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state645, block645]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state646, block646]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state647, block647]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state648, block648]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state649, block649]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state650, block650]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state651, block651]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state652, block652]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state653, block653]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state654, block654]
  rw [finish_steps 16777215 tail 512 state655, block655]

theorem group41 (tail : Nat) :
    finish 16777215 (tail+8192) state656 = finish 16777215 tail state672 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state656, block656]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state657, block657]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state658, block658]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state659, block659]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state660, block660]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state661, block661]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state662, block662]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state663, block663]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state664, block664]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state665, block665]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state666, block666]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state667, block667]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state668, block668]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state669, block669]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state670, block670]
  rw [finish_steps 16777215 tail 512 state671, block671]

theorem group42 (tail : Nat) :
    finish 16777215 (tail+8192) state672 = finish 16777215 tail state688 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state672, block672]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state673, block673]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state674, block674]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state675, block675]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state676, block676]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state677, block677]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state678, block678]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state679, block679]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state680, block680]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state681, block681]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state682, block682]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state683, block683]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state684, block684]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state685, block685]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state686, block686]
  rw [finish_steps 16777215 tail 512 state687, block687]

theorem group43 (tail : Nat) :
    finish 16777215 (tail+8192) state688 = finish 16777215 tail state704 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state688, block688]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state689, block689]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state690, block690]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state691, block691]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state692, block692]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state693, block693]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state694, block694]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state695, block695]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state696, block696]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state697, block697]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state698, block698]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state699, block699]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state700, block700]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state701, block701]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state702, block702]
  rw [finish_steps 16777215 tail 512 state703, block703]

theorem group44 (tail : Nat) :
    finish 16777215 (tail+8192) state704 = finish 16777215 tail state720 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state704, block704]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state705, block705]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state706, block706]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state707, block707]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state708, block708]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state709, block709]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state710, block710]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state711, block711]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state712, block712]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state713, block713]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state714, block714]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state715, block715]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state716, block716]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state717, block717]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state718, block718]
  rw [finish_steps 16777215 tail 512 state719, block719]

theorem group45 (tail : Nat) :
    finish 16777215 (tail+8192) state720 = finish 16777215 tail state736 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state720, block720]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state721, block721]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state722, block722]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state723, block723]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state724, block724]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state725, block725]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state726, block726]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state727, block727]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state728, block728]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state729, block729]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state730, block730]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state731, block731]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state732, block732]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state733, block733]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state734, block734]
  rw [finish_steps 16777215 tail 512 state735, block735]

theorem group46 (tail : Nat) :
    finish 16777215 (tail+8192) state736 = finish 16777215 tail state752 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state736, block736]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state737, block737]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state738, block738]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state739, block739]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state740, block740]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state741, block741]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state742, block742]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state743, block743]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state744, block744]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state745, block745]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state746, block746]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state747, block747]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state748, block748]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state749, block749]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state750, block750]
  rw [finish_steps 16777215 tail 512 state751, block751]

theorem group47 (tail : Nat) :
    finish 16777215 (tail+8192) state752 = finish 16777215 tail state768 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state752, block752]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state753, block753]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state754, block754]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state755, block755]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state756, block756]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state757, block757]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state758, block758]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state759, block759]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state760, block760]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state761, block761]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state762, block762]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state763, block763]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state764, block764]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state765, block765]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state766, block766]
  rw [finish_steps 16777215 tail 512 state767, block767]

theorem group48 (tail : Nat) :
    finish 16777215 (tail+8192) state768 = finish 16777215 tail state784 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state768, block768]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state769, block769]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state770, block770]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state771, block771]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state772, block772]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state773, block773]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state774, block774]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state775, block775]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state776, block776]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state777, block777]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state778, block778]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state779, block779]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state780, block780]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state781, block781]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state782, block782]
  rw [finish_steps 16777215 tail 512 state783, block783]

theorem group49 (tail : Nat) :
    finish 16777215 (tail+8192) state784 = finish 16777215 tail state800 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state784, block784]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state785, block785]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state786, block786]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state787, block787]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state788, block788]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state789, block789]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state790, block790]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state791, block791]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state792, block792]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state793, block793]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state794, block794]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state795, block795]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state796, block796]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state797, block797]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state798, block798]
  rw [finish_steps 16777215 tail 512 state799, block799]

theorem group50 (tail : Nat) :
    finish 16777215 (tail+8192) state800 = finish 16777215 tail state816 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state800, block800]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state801, block801]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state802, block802]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state803, block803]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state804, block804]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state805, block805]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state806, block806]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state807, block807]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state808, block808]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state809, block809]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state810, block810]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state811, block811]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state812, block812]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state813, block813]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state814, block814]
  rw [finish_steps 16777215 tail 512 state815, block815]

theorem group51 (tail : Nat) :
    finish 16777215 (tail+8192) state816 = finish 16777215 tail state832 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state816, block816]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state817, block817]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state818, block818]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state819, block819]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state820, block820]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state821, block821]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state822, block822]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state823, block823]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state824, block824]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state825, block825]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state826, block826]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state827, block827]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state828, block828]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state829, block829]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state830, block830]
  rw [finish_steps 16777215 tail 512 state831, block831]

theorem group52 (tail : Nat) :
    finish 16777215 (tail+8192) state832 = finish 16777215 tail state848 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state832, block832]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state833, block833]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state834, block834]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state835, block835]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state836, block836]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state837, block837]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state838, block838]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state839, block839]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state840, block840]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state841, block841]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state842, block842]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state843, block843]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state844, block844]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state845, block845]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state846, block846]
  rw [finish_steps 16777215 tail 512 state847, block847]

theorem group53 (tail : Nat) :
    finish 16777215 (tail+8192) state848 = finish 16777215 tail state864 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state848, block848]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state849, block849]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state850, block850]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state851, block851]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state852, block852]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state853, block853]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state854, block854]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state855, block855]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state856, block856]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state857, block857]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state858, block858]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state859, block859]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state860, block860]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state861, block861]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state862, block862]
  rw [finish_steps 16777215 tail 512 state863, block863]

theorem group54 (tail : Nat) :
    finish 16777215 (tail+8192) state864 = finish 16777215 tail state880 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state864, block864]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state865, block865]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state866, block866]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state867, block867]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state868, block868]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state869, block869]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state870, block870]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state871, block871]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state872, block872]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state873, block873]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state874, block874]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state875, block875]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state876, block876]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state877, block877]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state878, block878]
  rw [finish_steps 16777215 tail 512 state879, block879]

theorem group55 (tail : Nat) :
    finish 16777215 (tail+8192) state880 = finish 16777215 tail state896 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state880, block880]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state881, block881]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state882, block882]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state883, block883]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state884, block884]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state885, block885]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state886, block886]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state887, block887]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state888, block888]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state889, block889]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state890, block890]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state891, block891]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state892, block892]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state893, block893]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state894, block894]
  rw [finish_steps 16777215 tail 512 state895, block895]

theorem group56 (tail : Nat) :
    finish 16777215 (tail+8192) state896 = finish 16777215 tail state912 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state896, block896]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state897, block897]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state898, block898]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state899, block899]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state900, block900]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state901, block901]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state902, block902]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state903, block903]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state904, block904]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state905, block905]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state906, block906]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state907, block907]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state908, block908]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state909, block909]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state910, block910]
  rw [finish_steps 16777215 tail 512 state911, block911]

theorem group57 (tail : Nat) :
    finish 16777215 (tail+8192) state912 = finish 16777215 tail state928 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state912, block912]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state913, block913]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state914, block914]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state915, block915]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state916, block916]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state917, block917]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state918, block918]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state919, block919]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state920, block920]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state921, block921]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state922, block922]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state923, block923]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state924, block924]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state925, block925]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state926, block926]
  rw [finish_steps 16777215 tail 512 state927, block927]

theorem group58 (tail : Nat) :
    finish 16777215 (tail+8192) state928 = finish 16777215 tail state944 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state928, block928]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state929, block929]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state930, block930]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state931, block931]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state932, block932]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state933, block933]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state934, block934]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state935, block935]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state936, block936]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state937, block937]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state938, block938]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state939, block939]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state940, block940]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state941, block941]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state942, block942]
  rw [finish_steps 16777215 tail 512 state943, block943]

theorem group59 (tail : Nat) :
    finish 16777215 (tail+8192) state944 = finish 16777215 tail state960 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state944, block944]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state945, block945]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state946, block946]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state947, block947]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state948, block948]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state949, block949]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state950, block950]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state951, block951]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state952, block952]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state953, block953]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state954, block954]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state955, block955]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state956, block956]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state957, block957]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state958, block958]
  rw [finish_steps 16777215 tail 512 state959, block959]

theorem group60 (tail : Nat) :
    finish 16777215 (tail+8192) state960 = finish 16777215 tail state976 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state960, block960]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state961, block961]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state962, block962]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state963, block963]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state964, block964]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state965, block965]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state966, block966]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state967, block967]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state968, block968]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state969, block969]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state970, block970]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state971, block971]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state972, block972]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state973, block973]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state974, block974]
  rw [finish_steps 16777215 tail 512 state975, block975]

theorem group61 (tail : Nat) :
    finish 16777215 (tail+8192) state976 = finish 16777215 tail state992 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state976, block976]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state977, block977]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state978, block978]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state979, block979]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state980, block980]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state981, block981]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state982, block982]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state983, block983]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state984, block984]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state985, block985]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state986, block986]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state987, block987]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state988, block988]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state989, block989]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state990, block990]
  rw [finish_steps 16777215 tail 512 state991, block991]

theorem group62 (tail : Nat) :
    finish 16777215 (tail+8192) state992 = finish 16777215 tail state1008 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state992, block992]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state993, block993]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state994, block994]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state995, block995]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state996, block996]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state997, block997]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state998, block998]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state999, block999]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1000, block1000]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1001, block1001]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1002, block1002]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1003, block1003]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1004, block1004]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1005, block1005]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1006, block1006]
  rw [finish_steps 16777215 tail 512 state1007, block1007]

theorem group63 (tail : Nat) :
    finish 16777215 (tail+8192) state1008 = finish 16777215 tail state1024 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1008, block1008]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1009, block1009]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1010, block1010]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1011, block1011]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1012, block1012]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1013, block1013]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1014, block1014]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1015, block1015]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1016, block1016]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1017, block1017]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1018, block1018]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1019, block1019]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1020, block1020]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1021, block1021]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1022, block1022]
  rw [finish_steps 16777215 tail 512 state1023, block1023]

theorem group64 (tail : Nat) :
    finish 16777215 (tail+8192) state1024 = finish 16777215 tail state1040 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1024, block1024]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1025, block1025]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1026, block1026]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1027, block1027]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1028, block1028]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1029, block1029]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1030, block1030]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1031, block1031]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1032, block1032]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1033, block1033]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1034, block1034]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1035, block1035]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1036, block1036]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1037, block1037]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1038, block1038]
  rw [finish_steps 16777215 tail 512 state1039, block1039]

theorem group65 (tail : Nat) :
    finish 16777215 (tail+8192) state1040 = finish 16777215 tail state1056 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1040, block1040]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1041, block1041]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1042, block1042]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1043, block1043]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1044, block1044]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1045, block1045]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1046, block1046]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1047, block1047]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1048, block1048]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1049, block1049]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1050, block1050]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1051, block1051]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1052, block1052]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1053, block1053]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1054, block1054]
  rw [finish_steps 16777215 tail 512 state1055, block1055]

theorem group66 (tail : Nat) :
    finish 16777215 (tail+8192) state1056 = finish 16777215 tail state1072 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1056, block1056]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1057, block1057]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1058, block1058]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1059, block1059]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1060, block1060]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1061, block1061]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1062, block1062]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1063, block1063]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1064, block1064]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1065, block1065]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1066, block1066]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1067, block1067]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1068, block1068]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1069, block1069]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1070, block1070]
  rw [finish_steps 16777215 tail 512 state1071, block1071]

theorem group67 (tail : Nat) :
    finish 16777215 (tail+8192) state1072 = finish 16777215 tail state1088 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1072, block1072]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1073, block1073]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1074, block1074]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1075, block1075]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1076, block1076]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1077, block1077]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1078, block1078]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1079, block1079]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1080, block1080]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1081, block1081]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1082, block1082]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1083, block1083]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1084, block1084]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1085, block1085]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1086, block1086]
  rw [finish_steps 16777215 tail 512 state1087, block1087]

theorem group68 (tail : Nat) :
    finish 16777215 (tail+8192) state1088 = finish 16777215 tail state1104 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1088, block1088]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1089, block1089]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1090, block1090]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1091, block1091]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1092, block1092]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1093, block1093]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1094, block1094]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1095, block1095]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1096, block1096]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1097, block1097]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1098, block1098]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1099, block1099]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1100, block1100]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1101, block1101]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1102, block1102]
  rw [finish_steps 16777215 tail 512 state1103, block1103]

theorem group69 (tail : Nat) :
    finish 16777215 (tail+8192) state1104 = finish 16777215 tail state1120 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1104, block1104]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1105, block1105]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1106, block1106]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1107, block1107]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1108, block1108]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1109, block1109]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1110, block1110]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1111, block1111]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1112, block1112]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1113, block1113]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1114, block1114]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1115, block1115]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1116, block1116]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1117, block1117]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1118, block1118]
  rw [finish_steps 16777215 tail 512 state1119, block1119]

theorem group70 (tail : Nat) :
    finish 16777215 (tail+8192) state1120 = finish 16777215 tail state1136 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1120, block1120]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1121, block1121]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1122, block1122]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1123, block1123]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1124, block1124]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1125, block1125]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1126, block1126]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1127, block1127]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1128, block1128]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1129, block1129]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1130, block1130]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1131, block1131]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1132, block1132]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1133, block1133]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1134, block1134]
  rw [finish_steps 16777215 tail 512 state1135, block1135]

theorem group71 (tail : Nat) :
    finish 16777215 (tail+8192) state1136 = finish 16777215 tail state1152 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1136, block1136]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1137, block1137]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1138, block1138]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1139, block1139]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1140, block1140]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1141, block1141]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1142, block1142]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1143, block1143]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1144, block1144]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1145, block1145]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1146, block1146]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1147, block1147]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1148, block1148]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1149, block1149]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1150, block1150]
  rw [finish_steps 16777215 tail 512 state1151, block1151]

theorem group72 (tail : Nat) :
    finish 16777215 (tail+8192) state1152 = finish 16777215 tail state1168 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1152, block1152]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1153, block1153]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1154, block1154]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1155, block1155]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1156, block1156]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1157, block1157]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1158, block1158]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1159, block1159]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1160, block1160]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1161, block1161]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1162, block1162]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1163, block1163]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1164, block1164]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1165, block1165]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1166, block1166]
  rw [finish_steps 16777215 tail 512 state1167, block1167]

theorem group73 (tail : Nat) :
    finish 16777215 (tail+8192) state1168 = finish 16777215 tail state1184 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1168, block1168]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1169, block1169]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1170, block1170]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1171, block1171]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1172, block1172]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1173, block1173]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1174, block1174]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1175, block1175]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1176, block1176]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1177, block1177]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1178, block1178]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1179, block1179]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1180, block1180]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1181, block1181]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1182, block1182]
  rw [finish_steps 16777215 tail 512 state1183, block1183]

theorem group74 (tail : Nat) :
    finish 16777215 (tail+8192) state1184 = finish 16777215 tail state1200 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1184, block1184]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1185, block1185]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1186, block1186]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1187, block1187]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1188, block1188]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1189, block1189]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1190, block1190]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1191, block1191]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1192, block1192]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1193, block1193]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1194, block1194]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1195, block1195]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1196, block1196]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1197, block1197]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1198, block1198]
  rw [finish_steps 16777215 tail 512 state1199, block1199]

theorem group75 (tail : Nat) :
    finish 16777215 (tail+8192) state1200 = finish 16777215 tail state1216 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1200, block1200]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1201, block1201]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1202, block1202]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1203, block1203]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1204, block1204]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1205, block1205]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1206, block1206]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1207, block1207]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1208, block1208]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1209, block1209]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1210, block1210]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1211, block1211]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1212, block1212]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1213, block1213]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1214, block1214]
  rw [finish_steps 16777215 tail 512 state1215, block1215]

theorem group76 (tail : Nat) :
    finish 16777215 (tail+8192) state1216 = finish 16777215 tail state1232 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1216, block1216]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1217, block1217]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1218, block1218]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1219, block1219]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1220, block1220]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1221, block1221]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1222, block1222]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1223, block1223]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1224, block1224]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1225, block1225]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1226, block1226]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1227, block1227]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1228, block1228]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1229, block1229]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1230, block1230]
  rw [finish_steps 16777215 tail 512 state1231, block1231]

theorem group77 (tail : Nat) :
    finish 16777215 (tail+8192) state1232 = finish 16777215 tail state1248 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1232, block1232]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1233, block1233]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1234, block1234]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1235, block1235]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1236, block1236]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1237, block1237]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1238, block1238]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1239, block1239]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1240, block1240]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1241, block1241]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1242, block1242]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1243, block1243]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1244, block1244]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1245, block1245]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1246, block1246]
  rw [finish_steps 16777215 tail 512 state1247, block1247]

theorem group78 (tail : Nat) :
    finish 16777215 (tail+8192) state1248 = finish 16777215 tail state1264 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1248, block1248]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1249, block1249]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1250, block1250]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1251, block1251]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1252, block1252]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1253, block1253]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1254, block1254]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1255, block1255]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1256, block1256]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1257, block1257]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1258, block1258]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1259, block1259]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1260, block1260]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1261, block1261]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1262, block1262]
  rw [finish_steps 16777215 tail 512 state1263, block1263]

theorem group79 (tail : Nat) :
    finish 16777215 (tail+8192) state1264 = finish 16777215 tail state1280 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1264, block1264]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1265, block1265]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1266, block1266]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1267, block1267]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1268, block1268]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1269, block1269]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1270, block1270]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1271, block1271]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1272, block1272]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1273, block1273]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1274, block1274]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1275, block1275]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1276, block1276]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1277, block1277]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1278, block1278]
  rw [finish_steps 16777215 tail 512 state1279, block1279]

theorem group80 (tail : Nat) :
    finish 16777215 (tail+8192) state1280 = finish 16777215 tail state1296 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1280, block1280]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1281, block1281]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1282, block1282]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1283, block1283]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1284, block1284]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1285, block1285]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1286, block1286]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1287, block1287]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1288, block1288]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1289, block1289]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1290, block1290]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1291, block1291]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1292, block1292]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1293, block1293]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1294, block1294]
  rw [finish_steps 16777215 tail 512 state1295, block1295]

theorem group81 (tail : Nat) :
    finish 16777215 (tail+8192) state1296 = finish 16777215 tail state1312 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1296, block1296]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1297, block1297]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1298, block1298]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1299, block1299]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1300, block1300]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1301, block1301]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1302, block1302]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1303, block1303]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1304, block1304]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1305, block1305]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1306, block1306]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1307, block1307]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1308, block1308]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1309, block1309]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1310, block1310]
  rw [finish_steps 16777215 tail 512 state1311, block1311]

theorem group82 (tail : Nat) :
    finish 16777215 (tail+8192) state1312 = finish 16777215 tail state1328 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1312, block1312]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1313, block1313]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1314, block1314]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1315, block1315]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1316, block1316]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1317, block1317]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1318, block1318]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1319, block1319]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1320, block1320]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1321, block1321]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1322, block1322]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1323, block1323]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1324, block1324]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1325, block1325]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1326, block1326]
  rw [finish_steps 16777215 tail 512 state1327, block1327]

theorem group83 (tail : Nat) :
    finish 16777215 (tail+8192) state1328 = finish 16777215 tail state1344 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1328, block1328]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1329, block1329]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1330, block1330]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1331, block1331]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1332, block1332]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1333, block1333]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1334, block1334]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1335, block1335]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1336, block1336]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1337, block1337]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1338, block1338]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1339, block1339]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1340, block1340]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1341, block1341]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1342, block1342]
  rw [finish_steps 16777215 tail 512 state1343, block1343]

theorem group84 (tail : Nat) :
    finish 16777215 (tail+8192) state1344 = finish 16777215 tail state1360 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1344, block1344]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1345, block1345]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1346, block1346]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1347, block1347]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1348, block1348]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1349, block1349]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1350, block1350]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1351, block1351]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1352, block1352]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1353, block1353]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1354, block1354]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1355, block1355]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1356, block1356]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1357, block1357]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1358, block1358]
  rw [finish_steps 16777215 tail 512 state1359, block1359]

theorem group85 (tail : Nat) :
    finish 16777215 (tail+8192) state1360 = finish 16777215 tail state1376 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1360, block1360]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1361, block1361]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1362, block1362]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1363, block1363]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1364, block1364]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1365, block1365]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1366, block1366]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1367, block1367]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1368, block1368]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1369, block1369]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1370, block1370]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1371, block1371]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1372, block1372]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1373, block1373]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1374, block1374]
  rw [finish_steps 16777215 tail 512 state1375, block1375]

theorem group86 (tail : Nat) :
    finish 16777215 (tail+8192) state1376 = finish 16777215 tail state1392 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1376, block1376]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1377, block1377]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1378, block1378]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1379, block1379]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1380, block1380]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1381, block1381]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1382, block1382]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1383, block1383]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1384, block1384]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1385, block1385]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1386, block1386]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1387, block1387]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1388, block1388]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1389, block1389]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1390, block1390]
  rw [finish_steps 16777215 tail 512 state1391, block1391]

theorem group87 (tail : Nat) :
    finish 16777215 (tail+8192) state1392 = finish 16777215 tail state1408 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1392, block1392]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1393, block1393]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1394, block1394]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1395, block1395]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1396, block1396]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1397, block1397]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1398, block1398]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1399, block1399]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1400, block1400]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1401, block1401]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1402, block1402]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1403, block1403]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1404, block1404]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1405, block1405]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1406, block1406]
  rw [finish_steps 16777215 tail 512 state1407, block1407]

theorem group88 (tail : Nat) :
    finish 16777215 (tail+8192) state1408 = finish 16777215 tail state1424 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1408, block1408]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1409, block1409]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1410, block1410]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1411, block1411]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1412, block1412]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1413, block1413]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1414, block1414]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1415, block1415]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1416, block1416]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1417, block1417]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1418, block1418]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1419, block1419]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1420, block1420]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1421, block1421]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1422, block1422]
  rw [finish_steps 16777215 tail 512 state1423, block1423]

theorem group89 (tail : Nat) :
    finish 16777215 (tail+8192) state1424 = finish 16777215 tail state1440 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1424, block1424]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1425, block1425]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1426, block1426]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1427, block1427]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1428, block1428]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1429, block1429]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1430, block1430]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1431, block1431]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1432, block1432]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1433, block1433]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1434, block1434]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1435, block1435]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1436, block1436]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1437, block1437]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1438, block1438]
  rw [finish_steps 16777215 tail 512 state1439, block1439]

theorem group90 (tail : Nat) :
    finish 16777215 (tail+8192) state1440 = finish 16777215 tail state1456 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1440, block1440]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1441, block1441]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1442, block1442]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1443, block1443]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1444, block1444]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1445, block1445]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1446, block1446]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1447, block1447]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1448, block1448]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1449, block1449]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1450, block1450]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1451, block1451]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1452, block1452]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1453, block1453]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1454, block1454]
  rw [finish_steps 16777215 tail 512 state1455, block1455]

theorem group91 (tail : Nat) :
    finish 16777215 (tail+8192) state1456 = finish 16777215 tail state1472 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1456, block1456]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1457, block1457]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1458, block1458]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1459, block1459]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1460, block1460]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1461, block1461]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1462, block1462]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1463, block1463]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1464, block1464]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1465, block1465]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1466, block1466]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1467, block1467]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1468, block1468]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1469, block1469]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1470, block1470]
  rw [finish_steps 16777215 tail 512 state1471, block1471]

theorem group92 (tail : Nat) :
    finish 16777215 (tail+8192) state1472 = finish 16777215 tail state1488 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1472, block1472]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1473, block1473]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1474, block1474]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1475, block1475]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1476, block1476]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1477, block1477]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1478, block1478]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1479, block1479]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1480, block1480]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1481, block1481]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1482, block1482]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1483, block1483]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1484, block1484]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1485, block1485]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1486, block1486]
  rw [finish_steps 16777215 tail 512 state1487, block1487]

theorem group93 (tail : Nat) :
    finish 16777215 (tail+8192) state1488 = finish 16777215 tail state1504 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1488, block1488]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1489, block1489]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1490, block1490]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1491, block1491]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1492, block1492]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1493, block1493]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1494, block1494]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1495, block1495]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1496, block1496]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1497, block1497]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1498, block1498]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1499, block1499]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1500, block1500]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1501, block1501]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1502, block1502]
  rw [finish_steps 16777215 tail 512 state1503, block1503]

theorem group94 (tail : Nat) :
    finish 16777215 (tail+8192) state1504 = finish 16777215 tail state1520 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1504, block1504]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1505, block1505]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1506, block1506]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1507, block1507]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1508, block1508]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1509, block1509]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1510, block1510]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1511, block1511]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1512, block1512]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1513, block1513]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1514, block1514]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1515, block1515]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1516, block1516]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1517, block1517]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1518, block1518]
  rw [finish_steps 16777215 tail 512 state1519, block1519]

theorem group95 (tail : Nat) :
    finish 16777215 (tail+8192) state1520 = finish 16777215 tail state1536 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1520, block1520]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1521, block1521]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1522, block1522]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1523, block1523]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1524, block1524]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1525, block1525]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1526, block1526]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1527, block1527]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1528, block1528]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1529, block1529]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1530, block1530]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1531, block1531]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1532, block1532]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1533, block1533]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1534, block1534]
  rw [finish_steps 16777215 tail 512 state1535, block1535]

theorem group96 (tail : Nat) :
    finish 16777215 (tail+8192) state1536 = finish 16777215 tail state1552 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1536, block1536]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1537, block1537]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1538, block1538]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1539, block1539]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1540, block1540]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1541, block1541]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1542, block1542]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1543, block1543]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1544, block1544]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1545, block1545]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1546, block1546]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1547, block1547]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1548, block1548]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1549, block1549]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1550, block1550]
  rw [finish_steps 16777215 tail 512 state1551, block1551]

theorem group97 (tail : Nat) :
    finish 16777215 (tail+8192) state1552 = finish 16777215 tail state1568 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1552, block1552]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1553, block1553]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1554, block1554]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1555, block1555]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1556, block1556]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1557, block1557]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1558, block1558]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1559, block1559]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1560, block1560]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1561, block1561]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1562, block1562]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1563, block1563]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1564, block1564]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1565, block1565]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1566, block1566]
  rw [finish_steps 16777215 tail 512 state1567, block1567]

theorem group98 (tail : Nat) :
    finish 16777215 (tail+8192) state1568 = finish 16777215 tail state1584 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1568, block1568]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1569, block1569]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1570, block1570]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1571, block1571]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1572, block1572]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1573, block1573]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1574, block1574]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1575, block1575]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1576, block1576]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1577, block1577]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1578, block1578]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1579, block1579]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1580, block1580]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1581, block1581]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1582, block1582]
  rw [finish_steps 16777215 tail 512 state1583, block1583]

theorem group99 (tail : Nat) :
    finish 16777215 (tail+8192) state1584 = finish 16777215 tail state1600 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1584, block1584]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1585, block1585]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1586, block1586]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1587, block1587]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1588, block1588]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1589, block1589]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1590, block1590]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1591, block1591]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1592, block1592]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1593, block1593]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1594, block1594]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1595, block1595]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1596, block1596]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1597, block1597]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1598, block1598]
  rw [finish_steps 16777215 tail 512 state1599, block1599]

theorem group100 (tail : Nat) :
    finish 16777215 (tail+8192) state1600 = finish 16777215 tail state1616 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1600, block1600]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1601, block1601]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1602, block1602]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1603, block1603]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1604, block1604]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1605, block1605]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1606, block1606]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1607, block1607]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1608, block1608]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1609, block1609]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1610, block1610]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1611, block1611]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1612, block1612]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1613, block1613]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1614, block1614]
  rw [finish_steps 16777215 tail 512 state1615, block1615]

theorem group101 (tail : Nat) :
    finish 16777215 (tail+8192) state1616 = finish 16777215 tail state1632 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1616, block1616]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1617, block1617]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1618, block1618]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1619, block1619]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1620, block1620]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1621, block1621]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1622, block1622]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1623, block1623]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1624, block1624]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1625, block1625]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1626, block1626]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1627, block1627]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1628, block1628]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1629, block1629]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1630, block1630]
  rw [finish_steps 16777215 tail 512 state1631, block1631]

theorem group102 (tail : Nat) :
    finish 16777215 (tail+8192) state1632 = finish 16777215 tail state1648 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1632, block1632]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1633, block1633]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1634, block1634]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1635, block1635]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1636, block1636]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1637, block1637]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1638, block1638]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1639, block1639]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1640, block1640]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1641, block1641]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1642, block1642]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1643, block1643]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1644, block1644]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1645, block1645]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1646, block1646]
  rw [finish_steps 16777215 tail 512 state1647, block1647]

theorem group103 (tail : Nat) :
    finish 16777215 (tail+8192) state1648 = finish 16777215 tail state1664 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1648, block1648]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1649, block1649]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1650, block1650]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1651, block1651]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1652, block1652]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1653, block1653]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1654, block1654]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1655, block1655]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1656, block1656]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1657, block1657]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1658, block1658]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1659, block1659]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1660, block1660]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1661, block1661]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1662, block1662]
  rw [finish_steps 16777215 tail 512 state1663, block1663]

theorem group104 (tail : Nat) :
    finish 16777215 (tail+8192) state1664 = finish 16777215 tail state1680 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1664, block1664]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1665, block1665]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1666, block1666]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1667, block1667]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1668, block1668]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1669, block1669]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1670, block1670]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1671, block1671]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1672, block1672]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1673, block1673]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1674, block1674]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1675, block1675]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1676, block1676]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1677, block1677]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1678, block1678]
  rw [finish_steps 16777215 tail 512 state1679, block1679]

theorem group105 (tail : Nat) :
    finish 16777215 (tail+8192) state1680 = finish 16777215 tail state1696 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1680, block1680]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1681, block1681]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1682, block1682]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1683, block1683]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1684, block1684]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1685, block1685]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1686, block1686]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1687, block1687]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1688, block1688]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1689, block1689]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1690, block1690]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1691, block1691]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1692, block1692]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1693, block1693]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1694, block1694]
  rw [finish_steps 16777215 tail 512 state1695, block1695]

theorem group106 (tail : Nat) :
    finish 16777215 (tail+8192) state1696 = finish 16777215 tail state1712 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1696, block1696]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1697, block1697]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1698, block1698]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1699, block1699]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1700, block1700]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1701, block1701]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1702, block1702]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1703, block1703]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1704, block1704]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1705, block1705]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1706, block1706]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1707, block1707]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1708, block1708]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1709, block1709]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1710, block1710]
  rw [finish_steps 16777215 tail 512 state1711, block1711]

theorem group107 (tail : Nat) :
    finish 16777215 (tail+8192) state1712 = finish 16777215 tail state1728 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1712, block1712]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1713, block1713]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1714, block1714]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1715, block1715]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1716, block1716]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1717, block1717]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1718, block1718]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1719, block1719]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1720, block1720]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1721, block1721]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1722, block1722]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1723, block1723]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1724, block1724]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1725, block1725]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1726, block1726]
  rw [finish_steps 16777215 tail 512 state1727, block1727]

theorem group108 (tail : Nat) :
    finish 16777215 (tail+8192) state1728 = finish 16777215 tail state1744 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1728, block1728]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1729, block1729]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1730, block1730]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1731, block1731]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1732, block1732]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1733, block1733]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1734, block1734]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1735, block1735]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1736, block1736]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1737, block1737]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1738, block1738]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1739, block1739]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1740, block1740]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1741, block1741]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1742, block1742]
  rw [finish_steps 16777215 tail 512 state1743, block1743]

theorem group109 (tail : Nat) :
    finish 16777215 (tail+8192) state1744 = finish 16777215 tail state1760 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1744, block1744]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1745, block1745]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1746, block1746]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1747, block1747]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1748, block1748]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1749, block1749]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1750, block1750]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1751, block1751]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1752, block1752]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1753, block1753]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1754, block1754]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1755, block1755]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1756, block1756]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1757, block1757]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1758, block1758]
  rw [finish_steps 16777215 tail 512 state1759, block1759]

theorem group110 (tail : Nat) :
    finish 16777215 (tail+8192) state1760 = finish 16777215 tail state1776 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1760, block1760]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1761, block1761]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1762, block1762]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1763, block1763]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1764, block1764]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1765, block1765]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1766, block1766]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1767, block1767]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1768, block1768]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1769, block1769]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1770, block1770]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1771, block1771]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1772, block1772]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1773, block1773]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1774, block1774]
  rw [finish_steps 16777215 tail 512 state1775, block1775]

theorem group111 (tail : Nat) :
    finish 16777215 (tail+8192) state1776 = finish 16777215 tail state1792 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1776, block1776]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1777, block1777]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1778, block1778]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1779, block1779]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1780, block1780]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1781, block1781]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1782, block1782]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1783, block1783]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1784, block1784]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1785, block1785]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1786, block1786]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1787, block1787]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1788, block1788]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1789, block1789]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1790, block1790]
  rw [finish_steps 16777215 tail 512 state1791, block1791]

theorem group112 (tail : Nat) :
    finish 16777215 (tail+8192) state1792 = finish 16777215 tail state1808 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1792, block1792]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1793, block1793]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1794, block1794]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1795, block1795]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1796, block1796]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1797, block1797]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1798, block1798]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1799, block1799]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1800, block1800]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1801, block1801]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1802, block1802]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1803, block1803]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1804, block1804]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1805, block1805]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1806, block1806]
  rw [finish_steps 16777215 tail 512 state1807, block1807]

theorem group113 (tail : Nat) :
    finish 16777215 (tail+8192) state1808 = finish 16777215 tail state1824 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1808, block1808]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1809, block1809]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1810, block1810]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1811, block1811]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1812, block1812]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1813, block1813]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1814, block1814]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1815, block1815]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1816, block1816]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1817, block1817]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1818, block1818]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1819, block1819]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1820, block1820]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1821, block1821]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1822, block1822]
  rw [finish_steps 16777215 tail 512 state1823, block1823]

theorem group114 (tail : Nat) :
    finish 16777215 (tail+8192) state1824 = finish 16777215 tail state1840 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1824, block1824]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1825, block1825]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1826, block1826]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1827, block1827]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1828, block1828]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1829, block1829]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1830, block1830]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1831, block1831]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1832, block1832]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1833, block1833]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1834, block1834]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1835, block1835]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1836, block1836]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1837, block1837]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1838, block1838]
  rw [finish_steps 16777215 tail 512 state1839, block1839]

theorem group115 (tail : Nat) :
    finish 16777215 (tail+8192) state1840 = finish 16777215 tail state1856 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1840, block1840]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1841, block1841]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1842, block1842]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1843, block1843]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1844, block1844]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1845, block1845]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1846, block1846]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1847, block1847]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1848, block1848]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1849, block1849]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1850, block1850]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1851, block1851]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1852, block1852]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1853, block1853]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1854, block1854]
  rw [finish_steps 16777215 tail 512 state1855, block1855]

theorem group116 (tail : Nat) :
    finish 16777215 (tail+8192) state1856 = finish 16777215 tail state1872 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1856, block1856]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1857, block1857]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1858, block1858]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1859, block1859]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1860, block1860]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1861, block1861]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1862, block1862]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1863, block1863]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1864, block1864]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1865, block1865]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1866, block1866]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1867, block1867]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1868, block1868]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1869, block1869]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1870, block1870]
  rw [finish_steps 16777215 tail 512 state1871, block1871]

theorem group117 (tail : Nat) :
    finish 16777215 (tail+8192) state1872 = finish 16777215 tail state1888 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1872, block1872]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1873, block1873]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1874, block1874]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1875, block1875]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1876, block1876]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1877, block1877]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1878, block1878]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1879, block1879]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1880, block1880]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1881, block1881]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1882, block1882]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1883, block1883]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1884, block1884]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1885, block1885]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1886, block1886]
  rw [finish_steps 16777215 tail 512 state1887, block1887]

theorem group118 (tail : Nat) :
    finish 16777215 (tail+8192) state1888 = finish 16777215 tail state1904 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1888, block1888]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1889, block1889]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1890, block1890]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1891, block1891]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1892, block1892]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1893, block1893]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1894, block1894]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1895, block1895]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1896, block1896]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1897, block1897]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1898, block1898]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1899, block1899]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1900, block1900]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1901, block1901]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1902, block1902]
  rw [finish_steps 16777215 tail 512 state1903, block1903]

theorem group119 (tail : Nat) :
    finish 16777215 (tail+8192) state1904 = finish 16777215 tail state1920 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1904, block1904]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1905, block1905]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1906, block1906]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1907, block1907]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1908, block1908]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1909, block1909]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1910, block1910]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1911, block1911]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1912, block1912]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1913, block1913]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1914, block1914]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1915, block1915]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1916, block1916]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1917, block1917]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1918, block1918]
  rw [finish_steps 16777215 tail 512 state1919, block1919]

theorem group120 (tail : Nat) :
    finish 16777215 (tail+8192) state1920 = finish 16777215 tail state1936 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1920, block1920]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1921, block1921]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1922, block1922]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1923, block1923]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1924, block1924]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1925, block1925]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1926, block1926]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1927, block1927]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1928, block1928]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1929, block1929]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1930, block1930]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1931, block1931]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1932, block1932]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1933, block1933]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1934, block1934]
  rw [finish_steps 16777215 tail 512 state1935, block1935]

theorem group121 (tail : Nat) :
    finish 16777215 (tail+8192) state1936 = finish 16777215 tail state1952 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1936, block1936]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1937, block1937]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1938, block1938]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1939, block1939]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1940, block1940]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1941, block1941]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1942, block1942]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1943, block1943]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1944, block1944]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1945, block1945]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1946, block1946]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1947, block1947]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1948, block1948]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1949, block1949]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1950, block1950]
  rw [finish_steps 16777215 tail 512 state1951, block1951]

theorem group122 (tail : Nat) :
    finish 16777215 (tail+8192) state1952 = finish 16777215 tail state1968 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1952, block1952]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1953, block1953]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1954, block1954]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1955, block1955]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1956, block1956]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1957, block1957]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1958, block1958]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1959, block1959]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1960, block1960]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1961, block1961]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1962, block1962]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1963, block1963]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1964, block1964]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1965, block1965]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1966, block1966]
  rw [finish_steps 16777215 tail 512 state1967, block1967]

theorem group123 (tail : Nat) :
    finish 16777215 (tail+8192) state1968 = finish 16777215 tail state1984 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1968, block1968]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1969, block1969]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1970, block1970]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1971, block1971]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1972, block1972]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1973, block1973]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1974, block1974]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1975, block1975]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1976, block1976]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1977, block1977]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1978, block1978]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1979, block1979]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1980, block1980]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1981, block1981]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1982, block1982]
  rw [finish_steps 16777215 tail 512 state1983, block1983]

theorem group124 (tail : Nat) :
    finish 16777215 (tail+8192) state1984 = finish 16777215 tail state2000 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state1984, block1984]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state1985, block1985]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state1986, block1986]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state1987, block1987]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state1988, block1988]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state1989, block1989]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state1990, block1990]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state1991, block1991]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state1992, block1992]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state1993, block1993]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state1994, block1994]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state1995, block1995]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state1996, block1996]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state1997, block1997]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state1998, block1998]
  rw [finish_steps 16777215 tail 512 state1999, block1999]

theorem group125 (tail : Nat) :
    finish 16777215 (tail+8192) state2000 = finish 16777215 tail state2016 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state2000, block2000]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state2001, block2001]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state2002, block2002]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state2003, block2003]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state2004, block2004]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state2005, block2005]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state2006, block2006]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state2007, block2007]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state2008, block2008]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state2009, block2009]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state2010, block2010]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state2011, block2011]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state2012, block2012]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state2013, block2013]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state2014, block2014]
  rw [finish_steps 16777215 tail 512 state2015, block2015]

theorem group126 (tail : Nat) :
    finish 16777215 (tail+8192) state2016 = finish 16777215 tail state2032 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state2016, block2016]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state2017, block2017]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state2018, block2018]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state2019, block2019]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state2020, block2020]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state2021, block2021]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state2022, block2022]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state2023, block2023]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state2024, block2024]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state2025, block2025]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state2026, block2026]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state2027, block2027]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state2028, block2028]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state2029, block2029]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state2030, block2030]
  rw [finish_steps 16777215 tail 512 state2031, block2031]

theorem group127 (tail : Nat) :
    finish 16777215 (tail+8192) state2032 = finish 16777215 tail state2048 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state2032, block2032]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state2033, block2033]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state2034, block2034]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state2035, block2035]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state2036, block2036]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state2037, block2037]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state2038, block2038]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state2039, block2039]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state2040, block2040]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state2041, block2041]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state2042, block2042]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state2043, block2043]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state2044, block2044]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state2045, block2045]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state2046, block2046]
  rw [finish_steps 16777215 tail 512 state2047, block2047]

theorem group128 (tail : Nat) :
    finish 16777215 (tail+8192) state2048 = finish 16777215 tail state2064 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state2048, block2048]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state2049, block2049]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state2050, block2050]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state2051, block2051]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state2052, block2052]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state2053, block2053]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state2054, block2054]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state2055, block2055]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state2056, block2056]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state2057, block2057]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state2058, block2058]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state2059, block2059]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state2060, block2060]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state2061, block2061]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state2062, block2062]
  rw [finish_steps 16777215 tail 512 state2063, block2063]

theorem group129 (tail : Nat) :
    finish 16777215 (tail+8192) state2064 = finish 16777215 tail state2080 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state2064, block2064]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state2065, block2065]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state2066, block2066]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state2067, block2067]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state2068, block2068]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state2069, block2069]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state2070, block2070]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state2071, block2071]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state2072, block2072]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state2073, block2073]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state2074, block2074]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state2075, block2075]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state2076, block2076]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state2077, block2077]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state2078, block2078]
  rw [finish_steps 16777215 tail 512 state2079, block2079]

theorem group130 (tail : Nat) :
    finish 16777215 (tail+8192) state2080 = finish 16777215 tail state2096 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state2080, block2080]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state2081, block2081]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state2082, block2082]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state2083, block2083]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state2084, block2084]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state2085, block2085]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state2086, block2086]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state2087, block2087]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state2088, block2088]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state2089, block2089]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state2090, block2090]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state2091, block2091]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state2092, block2092]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state2093, block2093]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state2094, block2094]
  rw [finish_steps 16777215 tail 512 state2095, block2095]

theorem group131 (tail : Nat) :
    finish 16777215 (tail+8192) state2096 = finish 16777215 tail state2112 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state2096, block2096]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state2097, block2097]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state2098, block2098]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state2099, block2099]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state2100, block2100]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state2101, block2101]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state2102, block2102]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state2103, block2103]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state2104, block2104]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state2105, block2105]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state2106, block2106]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state2107, block2107]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state2108, block2108]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state2109, block2109]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state2110, block2110]
  rw [finish_steps 16777215 tail 512 state2111, block2111]

theorem group132 (tail : Nat) :
    finish 16777215 (tail+8192) state2112 = finish 16777215 tail state2128 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state2112, block2112]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state2113, block2113]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state2114, block2114]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state2115, block2115]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state2116, block2116]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state2117, block2117]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state2118, block2118]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state2119, block2119]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state2120, block2120]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state2121, block2121]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state2122, block2122]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state2123, block2123]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state2124, block2124]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state2125, block2125]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state2126, block2126]
  rw [finish_steps 16777215 tail 512 state2127, block2127]

theorem group133 (tail : Nat) :
    finish 16777215 (tail+8192) state2128 = finish 16777215 tail state2144 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state2128, block2128]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state2129, block2129]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state2130, block2130]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state2131, block2131]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state2132, block2132]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state2133, block2133]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state2134, block2134]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state2135, block2135]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state2136, block2136]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state2137, block2137]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state2138, block2138]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state2139, block2139]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state2140, block2140]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state2141, block2141]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state2142, block2142]
  rw [finish_steps 16777215 tail 512 state2143, block2143]

theorem group134 (tail : Nat) :
    finish 16777215 (tail+8192) state2144 = finish 16777215 tail state2160 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state2144, block2144]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state2145, block2145]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state2146, block2146]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state2147, block2147]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state2148, block2148]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state2149, block2149]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state2150, block2150]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state2151, block2151]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state2152, block2152]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state2153, block2153]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state2154, block2154]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state2155, block2155]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state2156, block2156]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state2157, block2157]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state2158, block2158]
  rw [finish_steps 16777215 tail 512 state2159, block2159]

theorem group135 (tail : Nat) :
    finish 16777215 (tail+8192) state2160 = finish 16777215 tail state2176 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state2160, block2160]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state2161, block2161]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state2162, block2162]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state2163, block2163]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state2164, block2164]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state2165, block2165]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state2166, block2166]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state2167, block2167]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state2168, block2168]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state2169, block2169]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state2170, block2170]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state2171, block2171]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state2172, block2172]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state2173, block2173]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state2174, block2174]
  rw [finish_steps 16777215 tail 512 state2175, block2175]

theorem group136 (tail : Nat) :
    finish 16777215 (tail+8192) state2176 = finish 16777215 tail state2192 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state2176, block2176]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state2177, block2177]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state2178, block2178]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state2179, block2179]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state2180, block2180]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state2181, block2181]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state2182, block2182]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state2183, block2183]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state2184, block2184]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state2185, block2185]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state2186, block2186]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state2187, block2187]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state2188, block2188]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state2189, block2189]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state2190, block2190]
  rw [finish_steps 16777215 tail 512 state2191, block2191]

theorem group137 (tail : Nat) :
    finish 16777215 (tail+8192) state2192 = finish 16777215 tail state2208 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state2192, block2192]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state2193, block2193]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state2194, block2194]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state2195, block2195]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state2196, block2196]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state2197, block2197]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state2198, block2198]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state2199, block2199]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state2200, block2200]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state2201, block2201]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state2202, block2202]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state2203, block2203]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state2204, block2204]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state2205, block2205]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state2206, block2206]
  rw [finish_steps 16777215 tail 512 state2207, block2207]

theorem group138 (tail : Nat) :
    finish 16777215 (tail+8192) state2208 = finish 16777215 tail state2224 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state2208, block2208]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state2209, block2209]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state2210, block2210]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state2211, block2211]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state2212, block2212]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state2213, block2213]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state2214, block2214]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state2215, block2215]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state2216, block2216]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state2217, block2217]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state2218, block2218]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state2219, block2219]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state2220, block2220]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state2221, block2221]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state2222, block2222]
  rw [finish_steps 16777215 tail 512 state2223, block2223]

theorem group139 (tail : Nat) :
    finish 16777215 (tail+8192) state2224 = finish 16777215 tail state2240 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state2224, block2224]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state2225, block2225]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state2226, block2226]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state2227, block2227]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state2228, block2228]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state2229, block2229]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state2230, block2230]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state2231, block2231]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state2232, block2232]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state2233, block2233]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state2234, block2234]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state2235, block2235]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state2236, block2236]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state2237, block2237]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state2238, block2238]
  rw [finish_steps 16777215 tail 512 state2239, block2239]

theorem group140 (tail : Nat) :
    finish 16777215 (tail+8192) state2240 = finish 16777215 tail state2256 := by
  rw [show tail+8192 = (tail+7680)+512 by omega,
    finish_steps 16777215 (tail+7680) 512 state2240, block2240]
  rw [show tail+7680 = (tail+7168)+512 by omega,
    finish_steps 16777215 (tail+7168) 512 state2241, block2241]
  rw [show tail+7168 = (tail+6656)+512 by omega,
    finish_steps 16777215 (tail+6656) 512 state2242, block2242]
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state2243, block2243]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state2244, block2244]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state2245, block2245]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state2246, block2246]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state2247, block2247]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state2248, block2248]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state2249, block2249]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state2250, block2250]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state2251, block2251]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state2252, block2252]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state2253, block2253]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state2254, block2254]
  rw [finish_steps 16777215 tail 512 state2255, block2255]

theorem group141 (tail : Nat) :
    finish 16777215 (tail+6656) state2256 = finish 16777215 tail state2269 := by
  rw [show tail+6656 = (tail+6144)+512 by omega,
    finish_steps 16777215 (tail+6144) 512 state2256, block2256]
  rw [show tail+6144 = (tail+5632)+512 by omega,
    finish_steps 16777215 (tail+5632) 512 state2257, block2257]
  rw [show tail+5632 = (tail+5120)+512 by omega,
    finish_steps 16777215 (tail+5120) 512 state2258, block2258]
  rw [show tail+5120 = (tail+4608)+512 by omega,
    finish_steps 16777215 (tail+4608) 512 state2259, block2259]
  rw [show tail+4608 = (tail+4096)+512 by omega,
    finish_steps 16777215 (tail+4096) 512 state2260, block2260]
  rw [show tail+4096 = (tail+3584)+512 by omega,
    finish_steps 16777215 (tail+3584) 512 state2261, block2261]
  rw [show tail+3584 = (tail+3072)+512 by omega,
    finish_steps 16777215 (tail+3072) 512 state2262, block2262]
  rw [show tail+3072 = (tail+2560)+512 by omega,
    finish_steps 16777215 (tail+2560) 512 state2263, block2263]
  rw [show tail+2560 = (tail+2048)+512 by omega,
    finish_steps 16777215 (tail+2048) 512 state2264, block2264]
  rw [show tail+2048 = (tail+1536)+512 by omega,
    finish_steps 16777215 (tail+1536) 512 state2265, block2265]
  rw [show tail+1536 = (tail+1024)+512 by omega,
    finish_steps 16777215 (tail+1024) 512 state2266, block2266]
  rw [show tail+1024 = (tail+512)+512 by omega,
    finish_steps 16777215 (tail+512) 512 state2267, block2267]
  rw [finish_steps 16777215 tail 512 state2268, block2268]

theorem completed : finish 16777215 8388608 state0 = [2,11,107,197,1621,105143,405373,2323367] := by
  rw [group0 8380416]
  rw [group1 8372224]
  rw [group2 8364032]
  rw [group3 8355840]
  rw [group4 8347648]
  rw [group5 8339456]
  rw [group6 8331264]
  rw [group7 8323072]
  rw [group8 8314880]
  rw [group9 8306688]
  rw [group10 8298496]
  rw [group11 8290304]
  rw [group12 8282112]
  rw [group13 8273920]
  rw [group14 8265728]
  rw [group15 8257536]
  rw [group16 8249344]
  rw [group17 8241152]
  rw [group18 8232960]
  rw [group19 8224768]
  rw [group20 8216576]
  rw [group21 8208384]
  rw [group22 8200192]
  rw [group23 8192000]
  rw [group24 8183808]
  rw [group25 8175616]
  rw [group26 8167424]
  rw [group27 8159232]
  rw [group28 8151040]
  rw [group29 8142848]
  rw [group30 8134656]
  rw [group31 8126464]
  rw [group32 8118272]
  rw [group33 8110080]
  rw [group34 8101888]
  rw [group35 8093696]
  rw [group36 8085504]
  rw [group37 8077312]
  rw [group38 8069120]
  rw [group39 8060928]
  rw [group40 8052736]
  rw [group41 8044544]
  rw [group42 8036352]
  rw [group43 8028160]
  rw [group44 8019968]
  rw [group45 8011776]
  rw [group46 8003584]
  rw [group47 7995392]
  rw [group48 7987200]
  rw [group49 7979008]
  rw [group50 7970816]
  rw [group51 7962624]
  rw [group52 7954432]
  rw [group53 7946240]
  rw [group54 7938048]
  rw [group55 7929856]
  rw [group56 7921664]
  rw [group57 7913472]
  rw [group58 7905280]
  rw [group59 7897088]
  rw [group60 7888896]
  rw [group61 7880704]
  rw [group62 7872512]
  rw [group63 7864320]
  rw [group64 7856128]
  rw [group65 7847936]
  rw [group66 7839744]
  rw [group67 7831552]
  rw [group68 7823360]
  rw [group69 7815168]
  rw [group70 7806976]
  rw [group71 7798784]
  rw [group72 7790592]
  rw [group73 7782400]
  rw [group74 7774208]
  rw [group75 7766016]
  rw [group76 7757824]
  rw [group77 7749632]
  rw [group78 7741440]
  rw [group79 7733248]
  rw [group80 7725056]
  rw [group81 7716864]
  rw [group82 7708672]
  rw [group83 7700480]
  rw [group84 7692288]
  rw [group85 7684096]
  rw [group86 7675904]
  rw [group87 7667712]
  rw [group88 7659520]
  rw [group89 7651328]
  rw [group90 7643136]
  rw [group91 7634944]
  rw [group92 7626752]
  rw [group93 7618560]
  rw [group94 7610368]
  rw [group95 7602176]
  rw [group96 7593984]
  rw [group97 7585792]
  rw [group98 7577600]
  rw [group99 7569408]
  rw [group100 7561216]
  rw [group101 7553024]
  rw [group102 7544832]
  rw [group103 7536640]
  rw [group104 7528448]
  rw [group105 7520256]
  rw [group106 7512064]
  rw [group107 7503872]
  rw [group108 7495680]
  rw [group109 7487488]
  rw [group110 7479296]
  rw [group111 7471104]
  rw [group112 7462912]
  rw [group113 7454720]
  rw [group114 7446528]
  rw [group115 7438336]
  rw [group116 7430144]
  rw [group117 7421952]
  rw [group118 7413760]
  rw [group119 7405568]
  rw [group120 7397376]
  rw [group121 7389184]
  rw [group122 7380992]
  rw [group123 7372800]
  rw [group124 7364608]
  rw [group125 7356416]
  rw [group126 7348224]
  rw [group127 7340032]
  rw [group128 7331840]
  rw [group129 7323648]
  rw [group130 7315456]
  rw [group131 7307264]
  rw [group132 7299072]
  rw [group133 7290880]
  rw [group134 7282688]
  rw [group135 7274496]
  rw [group136 7266304]
  rw [group137 7258112]
  rw [group138 7249920]
  rw [group139 7241728]
  rw [group140 7233536]
  rw [group141 7226880]
  exact stopped_finish 16777215 7226880 state2269 (by rfl)

theorem manual_twist_factors : SubgroupPlan57.trialFrom 16777215 8388608 2 233970423115425145549737651362517029924 = [2,11,107,197,1621,105143,405373,2323367] :=
  (initial 16777215 8388608 2 233970423115425145549737651362517029924).symm.trans completed

end Cryptopals.TwistTrialCertificates60
