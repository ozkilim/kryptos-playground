# New source material, added 2026-11-27

A research round to give the swarm's idea generators raw material beyond the cipher text and the quotes. Every
fact in these files carries a source link and a confidence tag ([HIGH] / [MED] / [LOW]); "not found" lists are
at the end of each note. Nothing here guesses or reproduces the K4 plaintext.

| File | What it is |
|---|---|
| `data/site_elements.json`, `research_notes/site_and_physical.md` | The installation: all seven Morse messages (dot-dash strings from two independent transcriptions, stray E's, partial letters, reverse readings), compass rose and lodestone, the three sections and their elements, how the screen was made, letter counts, raised and offset letters, the K2 coordinate point. |
| `data/sanborn_works.json`, `research_notes/sanborn_other_works.md` | Sanborn's other text works: Antipodes (full transcription, differences from Kryptos), the Cyrillic Projector (cipher text, alphabets, plaintext, method), the pulped-document fragments (cipher texts, keys DECEIT and SHADOW, a K3-style transposition), 34 works in all, and the Kryptos folder titles in his archived papers. |
| `data/mengenlehreuhr.json` | The Berlin set-theory clock: lamp rows, colours, reading rule, history. Note: Sanborn's November 2025 letter says the K4 clock is the World Clock, so this is not his stated referent. |
| `data/texts/carter_1923_book_passage.txt` | Carter & Mace, *The Tomb of Tut-ankh-Amen* vol. 1 (1923), chapter V and the start of chapter VI: the passage K3 is cut from (public domain in the US). |
| `research_notes/themes_dates_handciphers.md` | K3 against Carter word by word, what Sanborn said about 1989 and Egypt, a timed timeline of 4-12 November 1989, dates and numbers around the sculpture, and field hand ciphers of the era from FM 34-40-2 with the marks each leaves. |

## Corrections to earlier notes in this repository

1. **Antipodes has one variant letter.** Character 179 of the Kryptos cipher panel (row 5, column 23, counting
   from 0; the R between `BJLBQC` and `TBJDFH`) is **E** on Antipodes, so K2 reads UNDERGROUND there. [HIGH, two sources
   with photographs.] The source note gives this as "row 6, column 24" counting from 1.
2. **The Cyrillic Projector is not a Quagmire III.** Plain and key letters are looked up in the straight Russian
   alphabet; only the cipher alphabet is keyed (ТЕНЬ), key МЕДУЗА. Re-run on the transcription.
3. **Its key does not restart at each block.** It runs unbroken over both cipher panels and restarts once, in
   the middle of a row, where the second message begins. `docs/CLUES.md` section 6 and
   `research_notes/sanborn_scheidt_methods.md` section 1a said "restarts at each block"; ideas that leaned on that
   (key restart per row or block) rested on a wrong reading of his habit.
4. **K3 follows the 1923 book, not Carter's journal.** The journal words the scene differently.

Checked independently when this was added: the DECEIT and SHADOW fragments decrypt as stated with the K1/K2
system on the KRYPTOS alphabet (the SHADOW piece is 97 letters as transcribed); character 179 of the panel
is R.

## Open conflicts worth knowing

* The end of the DIGETAL Morse sheet: INTERPRETATI + a cut dash, or INTERPRETATU.
* The compass rose bearing: four incompatible claims, none surveyed.
* Letter totals: CIA says 1,735; the carved transcript has 1,732 letters.
* Sanborn's papers at the Archives of American Art: the finding aid (revised May 2026) says open by
  appointment; an earlier note here says sealed for 50 years.
* Sanborn says the plaintext was written in 1988 and also that the fall of the Wall (November 1989) shaped it.

## Left out

Carter's 1922 excavation journal (Griffith Institute transcription) was collected but is not in the repository:
the Institute's page reserves all rights. Its differences from the book are summarised in
`themes_dates_handciphers.md`.
