rule Darcy_MAYUNDO_Autorun : worm
{
    meta:
        description = "autorun.inf qui lance le leurre USB-explorer.exe du ver MAYUNDO"
        author = "Docteur Darcy"
    strings:
        $lance = /(open|shellexecute|command)[ \t]*=[^\r\n]{0,100}USB-explorer\.exe/ nocase
        $lance16 = /(open|shellexecute|command)[ \t]*=[^\r\n]{0,100}USB-explorer\.exe/ nocase wide
    condition:
        filesize < 8KB and any of them
}
