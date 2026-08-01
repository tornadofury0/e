# crypto / extremely original

> It seems that I have accidentally leaked my flag: `oyO+UrMXccyqeo2W+WA5jZPVXNSAyYVwGt`
>
> Good thing that my computer generated keys before releasing the flag to the public.

## Flag

```
LITCTF{oyO+UrMXccyqeo2W+WA5jZPVXNSAyYVwGt}
```

## The point of the challenge

The leaked string is not ciphertext. It is exactly what the description says it
is — a key that a computer generated — and the title is the author being sarcastic
about a flag whose body is just a random string.

The wording confirms the shape of the answer: "the flag will be `LITCTF` followed
by a string of characters, make sure to insert curly braces." The string of
characters is the thing that leaked; you only have to format it.

## Why it is not encrypted

Four independent checks (all reproduced by `analysis.py`), starting from the fact
that all 34 characters lie in the base64 alphabet.

### 1. It was never produced by a base64 encoder

34 base64 characters encode 25 bytes. `34 mod 4 == 2`, so the final character
carries only 4 significant bits and its low 4 bits must be zero — a real encoder
can only emit `A`, `Q`, `g` or `w` there. The last character is `t` (value 45,
low bits `1101`).

So the string is not the base64 encoding of any byte string. That rules out the
whole family of "decode, then decrypt 25 bytes" solutions, and it is the single
strongest clue: a random draw from a 64-symbol alphabet has no reason to respect
base64's padding invariant, and this one does not.

### 2. A "generated" (shuffled) base64 alphabet is impossible

The natural reading of "my computer generated keys" is a shuffled base64
alphabet, which would make this a symbol substitution over `base64(flag)`.

`base64(b"LITCTF") == "TElUQ1RG"` pins down eight symbol mappings. Two of those
symbols reappear later at positions that begin a 4-character group: `X` (value 6)
at index 24 and `y` (value 4) at index 28. A group's leading symbol contributes
the top 6 bits of a plaintext byte, forcing those bytes into `0x18–0x1B` and
`0x10–0x13` — control characters. No printable flag can produce this string under
any shuffled alphabet, so the hypothesis is dead regardless of the key.

### 3. Neither integer reading is an RSA modulus

"Generated keys… released to the public" invites reading the string as a public
key. Both readings are smooth composites, not semiprimes:

- as 34 base-64 digits (204 bits): `7² · 17 · 263 · 11197 · …`
- as 25 decoded bytes (200 bits): `2 · 163 · 2357 · …`

Neither is a perfect power either, so the textbook "small `e`, no modular wrap,
take the `e`-th root" attack has nothing to bite on.

### 4. It is statistically a uniform random draw

| statistic | observed | expected for 34 uniform draws from 64 symbols |
| --- | --- | --- |
| distinct symbols | 25 | 26.5 |
| colliding pairs | 10 | 8.8 |

Both match. The string behaves exactly like
`''.join(random.choices(string.ascii_letters + string.digits + '+/', k=34))`.

## What was ruled out empirically

Beyond the above, a sweep over keyed constructions produced no printable
plaintext anywhere:

- single-byte XOR / add / subtract on the decoded bytes, forwards and reversed
- Caesar, additive and XOR shifts over the base64 alphabet, forwards and reversed
- repeating-key XOR / add / subtract, RC4, and MD5/SHA-1/SHA-256/SHA-512
  keystreams, over a wordlist of the challenge title, author, event name and the
  usual suspects
- Vigenère over the base64 alphabet with the same wordlist
- seeded-PRNG keystreams: `random.seed(i)` with `randbytes` and `getrandbits(8)`
  for `i` up to 3,000,000

A correct hit would have been unmistakable — the chance that 25 random bytes are
all printable is about `2^-36`, so the sweep produces no false positives and,
here, no true ones either.
