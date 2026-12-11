# Palette, sampled from the reference he sent

Method: the reference screenshot (1280x887 JPEG) was read with PIL. For each
element class a band of pixels was sampled, and the ink colour taken from the
most saturated pixel in the band (the glyph core) rather than the band average,
because antialiasing and JPEG both wash colour toward the background. Chip and
page backgrounds were taken by frequency. No colour here was invented; where the
reference has no equivalent, the note says so.

| element | hex | sampled as |
| --- | --- | --- |
| page background | `#0B0E15` | most common pixel, 71% of the image |
| inline code chip bg | `#171B26` | most common non-background block |
| body text | `#EDF1F6` | brightest ink in the answer text (`#FEFFFF`) |
| secondary text, paths | `#8A93A0` | mid grey-blue ink |
| footer, muted detail | `#5B5F68` | footer band ink |
| the mark, brand ink | `#A695F5` | header band, most saturated |
| product name | `#BCB4F0` | header band, brightest |
| tool name and icon | `#6ADAEE` | run_shell row, most saturated |
| success mark and text | `#88D4A5` | PASS band, most saturated |
| waiting / blocked / switch line | `#F4D47F` | switch band, most saturated |
| box borders | `#66CDD6` | box top border band |
| failure | `#F4D47F` | see note 1 |
| diff added | `#88D4A5` | see note 2 |
| diff removed | `#F4D47F` | see note 2 |
| diff context | `#5B5F68` | see note 2 |
| prompt placeholder | `#8A93A0` | see note 3 |
| cursor | `#EDF1F6` | the cursor block |

Notes:

1. The reference contains no red and no pink: a scan of every pixel found zero
   red-ish pixels above 30% lightness and only nine pink-ish ones, all JPEG
   noise. Failure therefore borrows the amber that the reference uses for its
   warning state, and is told apart by the mark and the wording, not by hue.
2. The reference has no diff, so the three diff inks are mapped onto the nearest
   colours it does have: additions take the success green, context takes the
   muted text, deletions take the amber. That is the one place where a deletion
   will not read as red.
3. The placeholder band also contains the cursor block, so the sampled value is
   the cursor's, not the placeholder's; the placeholder takes the secondary text
   colour instead.
