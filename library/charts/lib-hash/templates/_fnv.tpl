{{/*
FNV-1 64-bit hash function implementation in Helm.

The FNV-1 hash algorithm:
  hash = FNV_offset_basis (14695981039346656037)
  for each byte in input:
    hash = hash * FNV_prime (1099511628211)
    hash = hash XOR byte

Usage: {{ include "hash.fnv1.64" "mystring" }}
Returns: 64-bit hash as decimal string

Note: Due to Helm/Sprig limitations with 64-bit arithmetic and XOR,
this implementation uses split 32-bit arithmetic.
*/}}

{{- define "hash.fnv1.64.charcode" -}}
{{- /* Get ASCII code for a character */ -}}
{{- $char := . -}}
{{- $codes := dict "a" 97 "b" 98 "c" 99 "d" 100 "e" 101 "f" 102 "g" 103 "h" 104 "i" 105 "j" 106 "k" 107 "l" 108 "m" 109 "n" 110 "o" 111 "p" 112 "q" 113 "r" 114 "s" 115 "t" 116 "u" 117 "v" 118 "w" 119 "x" 120 "y" 121 "z" 122 "A" 65 "B" 66 "C" 67 "D" 68 "E" 69 "F" 70 "G" 71 "H" 72 "I" 73 "J" 74 "K" 75 "L" 76 "M" 77 "N" 78 "O" 79 "P" 80 "Q" 81 "R" 82 "S" 83 "T" 84 "U" 85 "V" 86 "W" 87 "X" 88 "Y" 89 "Z" 90 "0" 48 "1" 49 "2" 50 "3" 51 "4" 52 "5" 53 "6" 54 "7" 55 "8" 56 "9" 57 " " 32 "!" 33 "\"" 34 "#" 35 "$" 36 "%" 37 "&" 38 "'" 39 "(" 40 ")" 41 "*" 42 "+" 43 "," 44 "-" 45 "." 46 "/" 47 ":" 58 ";" 59 "<" 60 "=" 61 ">" 62 "?" 63 "@" 64 "[" 91 "\\" 92 "]" 93 "^" 94 "_" 95 "`" 96 "{" 123 "|" 124 "}" 125 "~" 126 -}}
{{- $code := index $codes $char -}}
{{- default 0 $code -}}
{{- end -}}

{{- define "hash.fnv1.64.xor8" -}}
{{- /* XOR a 32-bit number with an 8-bit byte using bit-by-bit computation */ -}}
{{- /* Input: list (hashLo, byte) where byte < 256 */ -}}
{{- $hashLo := index . 0 | int64 -}}
{{- $byte := index . 1 | int64 -}}
{{- /* Powers of 2 lookup for bits 0-7 (only need 8 bits for byte XOR) */ -}}
{{- $pow2 := list 1 2 4 8 16 32 64 128 256 512 1024 2048 4096 8192 16384 32768 65536 131072 262144 524288 1048576 2097152 4194304 8388608 16777216 33554432 67108864 134217728 268435456 536870912 1073741824 2147483648 -}}
{{- $result := int64 0 -}}
{{- $tempLo := $hashLo -}}
{{- $tempByte := $byte -}}
{{- range $bit := until 32 -}}
  {{- $bitHash := mod $tempLo 2 | int64 -}}
  {{- $bitByte := int64 0 -}}
  {{- if lt $bit 8 -}}
    {{- $bitByte = mod $tempByte 2 | int64 -}}
    {{- $tempByte = div $tempByte 2 | int64 -}}
  {{- end -}}
  {{- $tempLo = div $tempLo 2 | int64 -}}
  {{- if ne $bitHash $bitByte -}}
    {{- $result = add $result (index $pow2 $bit) | int64 -}}
  {{- end -}}
{{- end -}}
{{- $result -}}
{{- end -}}

{{- define "hash.fnv1.64" -}}
{{- $input := . -}}
{{- /* FNV-1 64-bit parameters */ -}}
{{- /* FNV_offset_basis = 14695981039346656037 = 0xcbf29ce484222325 */ -}}
{{- /* FNV_prime = 1099511628211 = 0x100000001b3 */ -}}
{{- /* Split offset basis into high (32-bit) and low (32-bit) parts */ -}}
{{- $hashHi := int64 3421674724 -}}{{- /* 0xcbf29ce4 */ -}}
{{- $hashLo := int64 2216829733 -}}{{- /* 0x84222325 */ -}}
{{- /* FNV prime split: 0x00000100 000001b3 */ -}}
{{- $primeHi := int64 256 -}}{{- /* 0x100 */ -}}
{{- $primeLo := int64 435 -}}{{- /* 0x1b3 */ -}}
{{- /* Modulus for 32-bit arithmetic */ -}}
{{- $mod32 := int64 4294967296 -}}
{{- /* Process each character */ -}}
{{- $chars := splitList "" $input -}}
{{- range $char := $chars -}}
  {{- if $char -}}
    {{- $byte := include "hash.fnv1.64.charcode" $char | int64 -}}
    {{- /* Step 1: Multiply hash by prime using split arithmetic */ -}}
    {{- /* hash = (hashHi * 2^32 + hashLo) * (primeHi * 2^32 + primeLo) mod 2^64 */ -}}
    {{- /* = hashLo*primeLo + (hashHi*primeLo + hashLo*primeHi)*2^32 mod 2^64 */ -}}
    {{- $mulLoLo := mul $hashLo $primeLo -}}
    {{- $newLo := mod $mulLoLo $mod32 | int64 -}}
    {{- $carry := div $mulLoLo $mod32 | int64 -}}
    {{- $mulHiLo := mul $hashHi $primeLo -}}
    {{- $mulLoHi := mul $hashLo $primeHi -}}
    {{- $newHi := add $mulHiLo (add $mulLoHi $carry) -}}
    {{- $newHi = mod $newHi $mod32 | int64 -}}
    {{- $hashHi = $newHi -}}
    {{- $hashLo = $newLo -}}
    {{- /* Step 2: XOR with byte (only affects low 8 bits) */ -}}
    {{- $hashLo = include "hash.fnv1.64.xor8" (list $hashLo $byte) | int64 -}}
  {{- end -}}
{{- end -}}
{{- /* Combine high and low parts into full 64-bit value */ -}}
{{- $result := add (mul $hashHi 4294967296) $hashLo -}}
{{- $result -}}
{{- end -}}

{{- define "hash.fnv1.64.hilo" -}}
{{- /* Returns FNV-1 64-bit hash as "hi,lo" string for further processing */ -}}
{{- $input := . -}}
{{- $hashHi := int64 3421674724 -}}
{{- $hashLo := int64 2216829733 -}}
{{- $primeHi := int64 256 -}}
{{- $primeLo := int64 435 -}}
{{- $mod32 := int64 4294967296 -}}
{{- $chars := splitList "" $input -}}
{{- range $char := $chars -}}
  {{- if $char -}}
    {{- $byte := include "hash.fnv1.64.charcode" $char | int64 -}}
    {{- $mulLoLo := mul $hashLo $primeLo -}}
    {{- $newLo := mod $mulLoLo $mod32 | int64 -}}
    {{- $carry := div $mulLoLo $mod32 | int64 -}}
    {{- $mulHiLo := mul $hashHi $primeLo -}}
    {{- $mulLoHi := mul $hashLo $primeHi -}}
    {{- $newHi := add $mulHiLo (add $mulLoHi $carry) -}}
    {{- $newHi = mod $newHi $mod32 | int64 -}}
    {{- $hashHi = $newHi -}}
    {{- $hashLo = $newLo -}}
    {{- $hashLo = include "hash.fnv1.64.xor8" (list $hashLo $byte) | int64 -}}
  {{- end -}}
{{- end -}}
{{- printf "%d,%d" $hashHi $hashLo -}}
{{- end -}}

{{- define "hash.fnv1.64.tobytes" -}}
{{- /* Convert 64-bit hash (as hi,lo) to base64 encoded 8 bytes */ -}}
{{- /* Input: "hi,lo" string */ -}}
{{- /* Returns: base64 encoded string of 8 bytes */ -}}
{{- $parts := splitList "," . -}}
{{- $hi := index $parts 0 | int64 -}}
{{- $lo := index $parts 1 | int64 -}}
{{- /* Extract bytes from hi (big-endian): byte0, byte1, byte2, byte3 */ -}}
{{- $b0 := mod (div $hi 16777216) 256 | int -}}
{{- $b1 := mod (div $hi 65536) 256 | int -}}
{{- $b2 := mod (div $hi 256) 256 | int -}}
{{- $b3 := mod $hi 256 | int -}}
{{- /* Extract bytes from lo (big-endian): byte4, byte5, byte6, byte7 */ -}}
{{- $b4 := mod (div $lo 16777216) 256 | int -}}
{{- $b5 := mod (div $lo 65536) 256 | int -}}
{{- $b6 := mod (div $lo 256) 256 | int -}}
{{- $b7 := mod $lo 256 | int -}}
{{- /* Base64 alphabet */ -}}
{{- $b64 := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/" -}}
{{- /* Encode 8 bytes to base64 (produces 12 chars with padding) */ -}}
{{- /* Bytes 0-2 -> 4 base64 chars */ -}}
{{- $i0 := div $b0 4 -}}
{{- $i1 := add (mul (mod $b0 4) 16) (div $b1 16) -}}
{{- $i2 := add (mul (mod $b1 16) 4) (div $b2 64) -}}
{{- $i3 := mod $b2 64 -}}
{{- /* Bytes 3-5 -> 4 base64 chars */ -}}
{{- $i4 := div $b3 4 -}}
{{- $i5 := add (mul (mod $b3 4) 16) (div $b4 16) -}}
{{- $i6 := add (mul (mod $b4 16) 4) (div $b5 64) -}}
{{- $i7 := mod $b5 64 -}}
{{- /* Bytes 6-7 + padding -> 4 base64 chars */ -}}
{{- $i8 := div $b6 4 -}}
{{- $i9 := add (mul (mod $b6 4) 16) (div $b7 16) -}}
{{- $i10 := mul (mod $b7 16) 4 -}}
{{- /* Build base64 string using substr */ -}}
{{- $c0 := substr ($i0 | int) (add $i0 1 | int) $b64 -}}
{{- $c1 := substr ($i1 | int) (add $i1 1 | int) $b64 -}}
{{- $c2 := substr ($i2 | int) (add $i2 1 | int) $b64 -}}
{{- $c3 := substr ($i3 | int) (add $i3 1 | int) $b64 -}}
{{- $c4 := substr ($i4 | int) (add $i4 1 | int) $b64 -}}
{{- $c5 := substr ($i5 | int) (add $i5 1 | int) $b64 -}}
{{- $c6 := substr ($i6 | int) (add $i6 1 | int) $b64 -}}
{{- $c7 := substr ($i7 | int) (add $i7 1 | int) $b64 -}}
{{- $c8 := substr ($i8 | int) (add $i8 1 | int) $b64 -}}
{{- $c9 := substr ($i9 | int) (add $i9 1 | int) $b64 -}}
{{- $c10 := substr ($i10 | int) (add $i10 1 | int) $b64 -}}
{{- printf "%s%s%s%s%s%s%s%s%s%s%s=" $c0 $c1 $c2 $c3 $c4 $c5 $c6 $c7 $c8 $c9 $c10 -}}
{{- end -}}

{{/*
Encode a string with its FNV-1 64-bit hash appended, base32 encoded, lowercase, no padding.

Usage: {{ include "hash.fnv1.64.b32enc" "kubernetes" }}
Returns: base32 encoded string (lowercase, no trailing =)

Example:
  {{ include "hash.fnv1.64.b32enc" "kubernetes" }}
  Output: nn2wezlsnzsxizltasfjs6hrvskzc
*/}}
{{- define "hash.fnv1.64.b32enc" -}}
{{- $input := . -}}
{{- /* Get the FNV-1 hash as hi,lo */ -}}
{{- $hilo := include "hash.fnv1.64.hilo" $input -}}
{{- /* Convert hash to base64 encoded bytes */ -}}
{{- $hashB64 := include "hash.fnv1.64.tobytes" $hilo -}}
{{- /* Decode base64 to raw bytes and concatenate with input */ -}}
{{- $hashBytes := $hashB64 | b64dec -}}
{{- $combined := printf "%s%s" $input $hashBytes -}}
{{- /* Base32 encode, convert to lowercase, and strip trailing = */ -}}
{{- regexReplaceAll "=+$" ( b32enc $combined | lower ) "" -}}
{{- end -}}

{{/*
Encode a string with FNV-1 64-bit initialization constant appended, base32 encoded, lowercase, no padding.
This uses the FNV-1 offset basis (0xcbf29ce484222325) instead of the computed hash.

Usage: {{ include "hash.fnv1.64.b32enc.init" "kubernetes" }}
Returns: base32 encoded string (lowercase, no trailing =)

Example:
  {{ include "hash.fnv1.64.b32enc.init" "kubernetes" }}
  Output: nn2wezlsnzsxizltzpzjzzeeeirsk
*/}}
{{- define "hash.fnv1.64.b32enc.init" -}}
{{- $input := . -}}
{{- /* FNV-1 64-bit offset basis as base64: 0xcbf29ce484222325 = y/Kc5IQiIyU= */ -}}
{{- $hashBytes := "y/Kc5IQiIyU=" | b64dec -}}
{{- /* Concatenate input string with hash bytes */ -}}
{{- $combined := printf "%s%s" $input $hashBytes -}}
{{- /* Base32 encode, convert to lowercase, and strip trailing = */ -}}
{{- regexReplaceAll "=+$" ( b32enc $combined | lower ) "" -}}
{{- end -}}

