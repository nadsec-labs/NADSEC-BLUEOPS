/* XRed / Synaptics - regles derivees de l'echantillon
   dace069bb8db1c84c6daaacd967466d93834822303c8c2af4c8890452db2660c */
import "pe"

rule XRed_Synaptics_Body_Or_Infected_PE
{
  meta:
    description = "Corps du ver XRed/Synaptics ou EXE infecte"
    hash = "dace069bb8db1c84c6daaacd967466d93834822303c8c2af4c8890452db2660c"
  strings:
    $c2   = "xred.mooo.com" ascii
    $s1   = "._cache_" ascii
    $s2   = "Synaptics2X" ascii
    $s3   = "XRed57 > " ascii
    $s4   = "KEYBOARDHOOK" ascii
    $s5   = "AUTORUNINJ" ascii
    $r1   = "EXEVSNX" wide
    $r2   = "KBHKS" wide
  condition:
    uint16(0) == 0x5A4D and $c2 and 3 of ($s*) and 1 of ($r*)
}

rule XRed_Synaptics_Infected_Host_File
{
  meta:
    description = "EXE infecte : l'original est dans la ressource EXERESX"
  condition:
    XRed_Synaptics_Body_Or_Infected_PE and
    for any i in (0..pe.number_of_resources-1) :
      (pe.resources[i].name_string == "E\x00X\x00E\x00R\x00E\x00S\x00X\x00")
}

rule XRed_KBHks_Keylogger_DLL
{
  meta:
    description = "DLL de hook clavier deposee par XRed"
    hash = "b9eae90f8e942cc4586d31dc484f29079651ad64c49f90d99f86932630c66af2"
  strings:
    $a = "KBHks.dll" ascii
    $b = "ElReceptor" ascii
  condition:
    uint16(0) == 0x5A4D and filesize < 100KB and all of them and
    pe.exports("HookOn") and pe.exports("HookOff")
}
