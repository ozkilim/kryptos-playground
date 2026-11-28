# Kryptos themes: Carter vs K3, Berlin clocks, 1989, key dates, hand ciphers

Compiled 2026-11-27. Companion files: `carter_1922_journal.txt`, `carter_1923_book_passage.txt`, `mengenlehreuhr.json`.
Tags: **[HIGH]** primary source or several independent sources agree; **[MED]** one decent source; **[LOW]** weak or
secondary only. "Not found" means no source was located; nothing below is filled in from memory.
Quotations from anything other than Carter are kept under 15 words.

---

## 1. Carter's text and how K3 differs from it

### Sources

- **Journal (manuscript, 1922):** Griffith Institute transcription,
  https://www.griffith.ox.ac.uk/discoveringTut/journals-and-diaries/season-1/journal.html (TAA i.2.1, pp. 25-41), and the
  pocket diary, https://www.griffith.ox.ac.uk/discoveringTut/journals-and-diaries/season-1/diary.html . [HIGH]
- **Book (1923):** Carter & Mace, *The Tomb of Tut.ankh.Amen*, vol. 1, Chapter V "The Finding of the Tomb". The passage is
  the last paragraph of the chapter: pp. 95-96 of the British printing
  (https://archive.org/details/in.ernet.dli.2015.77344; pagination matches the London Cassell edition, though the archive's
  metadata dates this scan 1926 and names no publisher) and pp. 141-142 of the 1923 New York Doran edition
  (https://archive.org/details/tomboftutankhame00cart_1). [HIGH]

### K3 follows the book, not the journal [HIGH]

K3's wording ("slowly, desperately slowly", "remains of passage debris that encumbered the lower part of the doorway",
"with trembling hands I made a tiny breach in the upper left hand corner", "details of the room within emerged ... from the
mist") is the 1923 book's. The journal entry for 26 November says the same things in different words ("Feverishly we cleared
away the remaining last scraps of rubbish", "a tiny breach in the top left hand corner"). The repo note that K3 paraphrases
"Carter's diary" is therefore loose: the source is the published book.

One exception worth knowing: the journal has "caused the candle to flicker"; the book has "causing the candle flame to
flicker"; K3 has CAUSED THE FLAME TO FLICKER. K3's verb form matches the journal, its noun the book. That can equally be
Sanborn's own grammar fix after cutting the sentence down.

### Word-by-word differences (book sentence -> K3)

Book text (the K3 part), from `carter_1923_book_passage.txt`:

> Slowly, desperately slowly it seemed to us as we watched, the remains of passage debris that encumbered the lower part of
> the doorway were removed, until at last we had the whole door clear before us. The decisive moment had arrived. With
> trembling hands I made a tiny breach in the upper left hand corner. Darkness and blank space, as far as an iron
> testing-rod could reach, showed that whatever lay beyond was empty, and not filled like the passage we had just cleared.
> Candle tests were applied as a precaution against possible foul gases, and then, widening the hole a little, I inserted
> the candle and peered in, Lord Carnarvon, Lady Evelyn and Callender standing anxiously beside me to hear the verdict. At
> first I could see nothing, the hot air escaping from the chamber causing the candle flame to flicker, but presently, as my
> eyes grew accustomed to the light, details of the room within emerged slowly from the mist, strange animals, statues, and
> gold -- everywhere the glint of gold. For the moment -- an eternity it must have seemed to the others standing by -- I was
> struck dumb with amazement, and when Lord Carnarvon, unable to stand the suspense any longer, inquired anxiously, "Can you
> see anything?" it was all I could do to get out the words, "Yes, wonderful things."

K3 plaintext (repo `data/sculpture/k3.json`, spaced): SLOWLY DESPARATLY SLOWLY THE REMAINS OF PASSAGE DEBRIS THAT ENCUMBERED
THE LOWER PART OF THE DOORWAY WAS REMOVED WITH TREMBLING HANDS I MADE A TINY BREACH IN THE UPPER LEFT HAND CORNER AND THEN
WIDENING THE HOLE A LITTLE I INSERTED THE CANDLE AND PEERED IN THE HOT AIR ESCAPING FROM THE CHAMBER CAUSED THE FLAME TO
FLICKER BUT PRESENTLY DETAILS OF THE ROOM WITHIN EMERGED FROM THE MIST X CAN YOU SEE ANYTHING Q

| # | Carter 1923 | K3 | Kind |
|---|---|---|---|
| 1 | desperately | DESPARATLY | misspelling (E->A, and an E dropped) |
| 2 | "it seemed to us as we watched," | (absent) | cut |
| 3 | "were removed" | WAS REMOVED | number changed (plural -> singular) |
| 4 | "until at last we had the whole door clear before us. The decisive moment had arrived." | (absent) | cut |
| 5 | "Darkness and blank space ... we had just cleared. Candle tests were applied as a precaution against possible foul gases," | (absent) | two sentences cut; CORNER runs straight into AND THEN |
| 6 | "Lord Carnarvon, Lady Evelyn and Callender standing anxiously beside me to hear the verdict. At first I could see nothing," | (absent) | cut (all three names go) |
| 7 | "causing the candle flame to flicker" | CAUSED THE FLAME TO FLICKER | participle -> past tense; "candle" dropped |
| 8 | "as my eyes grew accustomed to the light," | (absent) | cut |
| 9 | "emerged slowly from the mist" | EMERGED FROM THE MIST | "slowly" dropped |
| 10 | "strange animals, statues, and gold -- everywhere the glint of gold. For the moment ... inquired anxiously," | X | cut; X marks the break |
| 11 | "Can you see anything?" | CAN YOU SEE ANYTHING Q | kept word for word; "?" spelled Q |
| 12 | "Yes, wonderful things." | (absent) | Carter's answer is left out; K3 ends on the question |

Other facts for hypothesis-makers:

- The speaker of the question is Lord Carnarvon; the answer withheld from K3 is "Yes, wonderful things." (book) or, in the
  journal, "Yes, it is wonderful". Both versions are in the two text files. [HIGH]
- Date and time of the scene: 26 November 1922, "in about the middle of the afternoon" (journal); pocket diary: "Open second
  doorway about 4 pm" (a 2 and a 5 are struck out beside the 4). [HIGH]
- Distances in the two versions differ: journal "9 metres of the descending passage"; book "thirty feet down from the outer
  door". Staircase: sixteen steps (both). [HIGH]
- People present per the journal: Carter, Lord Carnarvon ("Ld. C."), Lady Evelyn Herbert ("Lady E"), Callender, and the
  Reises (foremen). The book names the first four only. [HIGH]

### Rights caution

The 1923 book is marked "No Copyright - United States" by the Internet Archive. The journal *transcription* page carries a
Griffith Institute notice (all rights reserved, no reproduction without permission). I did not resolve the legal status of
the unpublished journal; check before committing `carter_1922_journal.txt` to a public repository. The book passage is the
safer file to publish. [MED]

---

## 2. The Mengenlehreuhr (the other "Berlin Clock")

Full table: `mengenlehreuhr.json`. Summary:

| Row (top to bottom) | Lamps | Each lamp worth | Colours |
|---|---|---|---|
| 0 seconds | 1 round | changes state every second | not found |
| 1 hours | 4 | 5 hours | all red |
| 2 hours | 4 | 1 hour | all red |
| 3 minutes | 11 | 5 minutes | yellow, except lamps 3, 6, 9 (15, 30, 45 min) red |
| 4 minutes | 4 | 1 minute | all yellow |

- Read top to bottom: hour = 5 x (row 1 lit) + (row 2 lit); minute = 5 x (row 3 lit) + (row 4 lit). A base-5 place-value
  display, 0-23 h and 0-59 min; it has nothing to do with set theory. 23 time lamps + 1 seconds lamp = 24 fields; 11 red.
  [HIGH] https://de.wikipedia.org/wiki/Berlin-Uhr , https://en.wikipedia.org/wiki/Mengenlehreuhr ,
  https://europa-center-berlin.de/en/information/sights/
- Seconds lamp: switches every second. English Wikipedia alone says off on even, on on odd seconds (uncited). [LOW]
- Inventor Dieter Binninger, commissioned by the Berlin Senate; put up 17 June 1975 on the central reservation of the
  Kurfuerstendamm at Uhlandstrasse; total height 7 m including mast; Guinness record as first clock showing time by coloured
  light fields. [HIGH] (same sources; height also https://taz.de/Eine-ganz-besondere-Berliner-Uhr/!5581742)
- Stood at Kurfuerstendamm/Uhlandstrasse 1975-1995, so that is where it was in 1989-90. Shut down 1995; re-erected 1996 at
  Budapester Strasse in front of the Europa-Center (52.505153 N, 13.338878 E). [HIGH]
- 108 bulbs (taz) [MED]. Binninger died 1991 in a plane crash near Helmstedt (taz; year also de.wikipedia) [MED].
- Coordinates of the original Kurfuerstendamm site, lamp field dimensions, weight: not found.

### Which clock Sanborn meant

- **20 Nov 2014, New York Times (John Schwartz):** asked whether BERLIN CLOCK meant the Mengenlehreuhr, Sanborn said
  "You'd better delve into that particular clock" and that Berlin has "several really interesting clocks". No confirmation.
  [HIGH for the wording, via https://en.wikipedia.org/wiki/Kryptos and https://en.wikipedia.org/wiki/Mengenlehreuhr , both
  citing https://www.nytimes.com/2014/11/21/us/another-kryptos-clue-is-offered-in-a-24-year-old-mystery-at-the-cia.html ;
  the NYT page itself could not be fetched.]
- **12 Nov 2025, open letter to the Kryptos community:** the Berlin Clock in K4 is Berlin's World Clock, which he calls the
  gathering place of the crowds that brought down the Wall. [HIGH] Scan:
  https://www.documentcloud.org/documents/26229389-adobe-scan-nov-12-2025/ ; transcription:
  https://www.numberworld.blog/2025/11/jim-sanborn-open-letter.html ; report:
  https://www.scientificamerican.com/article/cia-kryptos-puzzle-creator-releases-final-clues/
- So the Mengenlehreuhr is a 2014 decoy or side-reading, not the stated referent. It stays useful only as a base-5/base-12
  number device (4, 4, 11, 4).

---

## 3. Berlin 1989 and Egypt 1986: what Sanborn said

| Date | Outlet | What he said (paraphrase) | Tag |
|---|---|---|---|
| 12 Nov 2025 | Open letter (DocumentCloud scan above; issued with his International Spy Museum talk) | Two events mattered when he wrote the plaintext in 1988: his second trip to Egypt, in late 1986, and the fall of the Berlin Wall. | HIGH |
| 12 Nov 2025 | same | The Berlin Clock is the World Clock. | HIGH |
| 12 Nov 2025 | same | The codes, from the entrance Morse code through K5, "are about delivering a message". | HIGH |
| 12 Nov 2025 | same | K5: 97 characters, a coding system similar to K4's, BERLINCLOCK in the same position; not on the CIA screen; to be shown in a public place if released. He links it to K2's "its buried out there somewhere". | HIGH |
| 12 Nov 2025 | same | Anything hidden on the CIA site would have had to be semi-ephemeral and undetectable: staff were escorted and the site scanned each evening. | HIGH |
| 12 Nov 2025 | same | In 1988 he made a copper proof-of-concept to test cutting 2,000 letters, several versions of the K1-K4 text of different lengths, and several alternate endings; one survives and is K5. | HIGH |
| 12 Nov 2025 | Scientific American (Dan Vergano) | On the mathematics: "Who says it is even a math solution?"; advice: creativity. | HIGH |
| Aug 2025 | Open letter, https://www.elonka.com/kryptos/OpenLetterAug2025.html | After K4 is solved "its riddle will persist as K5"; plaintext to be auctioned. No Berlin or Egypt content. | HIGH |

Sources for the table: https://www.numberworld.blog/2025/11/jim-sanborn-open-letter.html (transcription),
https://www.scientificamerican.com/article/cia-kryptos-puzzle-creator-releases-final-clues/ (12 Nov 2025),
https://www.aol.com/lifestyle/cia-home-unsolved-puzzle-35-130000201.html (Popular Mechanics, Darren Orf, 19 Nov 2025).

**A dating problem in his own statement.** [HIGH that the tension exists] The letter says the plaintext was written in 1988,
and the CIA says the design was chosen in November 1988 and the sculpture dedicated 3 November 1990. The Wall fell on
9 November 1989. So either the K4 plaintext was revised after November 1989 (the repo already notes it was "fixed before
1990"), or "the fall of the Berlin Wall" is loose for the 1989 events in general. Ed Scheidt retired from the CIA in
December 1989 (https://en.wikipedia.org/wiki/Edward_Scheidt [MED]). Sanborn has not explained this in any source found.

**Not found:** what Sanborn did or saw in Egypt in 1986 (route, sites, dates); the date of his first Egypt trip; any
statement by him tying a particular 1989 date or hour to K4. The 2009 Archives of American Art oral history
(https://snaccooperative.org/vocab_administrator/resources/7526165) may cover Egypt; its transcript was not read.

### Timeline, Berlin, November 1989 (local time, CET)

Main source: Chronik der Mauer (Bundeszentrale fuer politische Bildung / Deutschlandradio / ZZF),
https://www.chronik-der-mauer.de/chronik/_year1989/_month11/?month=11&year=1989&opennid=180316&moc=1 . Second source:
https://en.wikipedia.org/wiki/Fall_of_the_Berlin_Wall (which cites the Wilson Center transcript, Sarotte 2014, Sebestyen 2009).

| Date | Time | Event | Tag |
|---|---|---|---|
| 4 Nov (Sat) | morning to afternoon | Alexanderplatz demonstration, 250,000-500,000 people (Chronik) | HIGH |
| 9 Nov (Thu) | 09:00 | Four Interior Ministry / Stasi officers start drafting the new travel rule | MED |
| 9 Nov | 12:00 | Politburo approves the draft | MED |
| 9 Nov | 16:00 | Krenz presents it to the Central Committee | MED |
| 9 Nov | 17:30 | Krenz hands Schabowski the paper and press release | MED |
| 9 Nov | 18:00 | Schabowski's international press conference begins, live on GDR TV and radio | HIGH |
| 9 Nov | 18:50 (Chronik) / 18:53 (Wikipedia, Wilson Center transcript) | Schabowski announces the rule; asked when it applies: "Ab sofort, unverzueglich" | HIGH (event); times conflict by 3 min |
| 9 Nov | 19:00 / 19:01 | Press conference ends (Wikipedia body 19:00, its infobox 18:53-19:01) | MED |
| 9 Nov | 19:05 (Chronik: AP) / 19:04 (Wikipedia: dpa) | First wire flash that the GDR is opening the border; Chronik puts dpa at 19:41 | MED; sources conflict on which agency and minute |
| 9 Nov | 19:17 | ZDF "heute" shows excerpts | MED |
| 9 Nov | 20:00 | ARD "Tagesschau" leads with it | HIGH |
| 9 Nov | 20:15 | About 80 East Berliners at the crossings | MED |
| 9 Nov | 21:30 | 500-1,000 people at Bornholmer Strasse | MED |
| 9 Nov | 22:42 | ARD "Tagesthemen" (Hanns Joachim Friedrichs) opens with the border opening | MED |
| 9 Nov | 23:30 (Chronik) / 22:45, alt. 23:30 (Wikipedia) | Bornholmer Strasse crossing opened, checks stopped (commander Harald Jaeger) | HIGH (event); time conflicts |
| 10 Nov (Fri) | 00:20 | NVA puts the Berlin border regiments on heightened readiness | MED |
| 10 Nov | 01:00-02:00 | Thousands at/over the Wall at the Brandenburg Gate | MED |
| 10 Nov | 18:00 | Glienicke Bridge opened as the first new crossing | MED |
| 11 Nov (Sat) | 08:00 | New crossing Eberswalder Strasse opened | MED |
| 12 Nov (Sun) | 08:00 | New crossing Potsdamer Platz opened | MED |
| 22 Dec | not found | Brandenburg Gate opened (Kohl and Modrow) | HIGH |
| 13 Jun 1990 | n/a | Border troops begin official demolition (Bernauer Strasse) | MED |

Not found in the sources read: an opening time for Checkpoint Charlie; any timed event at the World Clock itself on
9-10 November. (The World Clock is covered in `research_notes/weltzeituhr_1989.md` and is not repeated here.)

---

## 4. Dates and numbers a human encipherer could have used

| Item | Value | Source | Tag |
|---|---|---|---|
| Design selected by NEA/CIA panel | November 1988 (day not found) | https://www.cia.gov/legacy/headquarters/kryptos-sculpture/ | HIGH |
| Commission | US$250,000 | CIA page; https://en.wikipedia.org/wiki/Kryptos | HIGH |
| Copyright date on the sculpture | 1988 | CIA page | MED |
| Sanborn's work with the cryptographer | four months | CIA page | MED |
| Dedication | 3 November 1990 | CIA page; Wikipedia | HIGH |
| New Headquarters Building completed | March 1991 | https://en.wikipedia.org/wiki/George_Bush_Center_for_Intelligence | MED |
| William H. Webster born / died | 6 March 1924 / 8 August 2025 | https://en.wikipedia.org/wiki/William_H._Webster | HIGH |
| Webster, FBI Director | 23 February 1978 - 25 May 1987 | same | HIGH |
| Webster, Director of Central Intelligence | 26 May 1987 - 31 August 1991 | same | HIGH |
| Jim Sanborn born | 14 November 1945, Washington DC (Wikipedia gives no citation) | https://en.wikipedia.org/wiki/Jim_Sanborn | MED |
| Ed Scheidt born | 20 July 1939, San Bernardino County, California (California Birth Index) | https://en.wikipedia.org/wiki/Edward_Scheidt | MED |
| Scheidt's CIA service | 1963 - December 1989 (26 years); Chairman, CIA Cryptographic Center | same | MED |
| CIA HQ coordinates | 38 57 06.12 N, 77 08 48.12 W (38.9517, -77.1467) | George Bush Center article | MED |
| Kryptos coordinates | 38 57 08 N, 77 08 45 W (38.95227, -77.14573) | https://en.wikipedia.org/wiki/Kryptos | MED |
| K2's coordinates (for comparison) | 38 57 6.5 N, 77 8 44 W | repo `docs/k1-k3.md` | HIGH |
| Ciphertext panel | 869 characters = 865 letters + 4 "?", in 28 rows | Wikipedia; recounted from repo `data/sculpture_layout.json` | HIGH |
| Tableau panel | 867 letters, 28 rows | same | HIGH |
| Both panels | 1,732 letters, 1,736 characters | derived from the two rows above | HIGH |
| CIA's own figure | "exactly 1,735 alphabetic letters" | CIA page | conflict, see below |
| Sanborn's round figures | 1,800 letters (NYT, 14 Aug 2025, via Wikipedia); 2,000 letters for the 1988 test piece (Nov 2025 letter) | Wikipedia Kryptos; numberworld transcription | MED |
| K4 / K5 length | 97 / 97 | Nov 2025 letter | HIGH |
| BERLIN clue (64-69) | 20 November 2010, New York Times (web; print 21 Nov) | https://www.nytimes.com/2010/11/21/us/21code.html via Wikipedia | HIGH |
| CLOCK clue (70-74) | 20 November 2014, New York Times | https://www.nytimes.com/2014/11/21/us/another-kryptos-clue-is-offered-in-a-24-year-old-mystery-at-the-cia.html via Wikipedia | HIGH |
| NORTHEAST clue (26-34) | 29 January 2020, New York Times | https://www.nytimes.com/interactive/2020/01/29/climate/kryptos-sculpture-final-clue.html via Wikipedia | HIGH |
| EAST clue (22-25) | made public 24 August 2020 (John Schwartz tweet); given privately from April 2020 | Wikipedia Kryptos | MED |
| Final clues letter | 12 November 2025 | DocumentCloud scan | HIGH |
| Auction close | 20 November 2025 | AOL / Popular Mechanics | HIGH |
| Carter's "day of days" | 26 November 1922, about 4 pm | Carter files | HIGH |
| Tomb staircase | 16 steps; first step found 4 November 1922 | Carter files | HIGH |

Conflicts:

- **Letter count.** CIA says 1,735 letters; the carved transcript gives 865 + 867 = 1,732 letters (1,736 characters with the
  four question marks). The CIA figure matches neither. The 2006 correction (one S left out of K2) would make the intended
  ciphertext 866 letters and the total 1,733, still not 1,735.
- **Clue days.** Both New York Times clue stories carry 20 November online and 21 November in the URL/print. 20 November is
  not Sanborn's birthday (14 November) nor the dedication day (3 November); the 2014 date is 11 days after the 25th
  anniversary of 9 November 1989.
- **Sanborn's 80th birthday.** Wikipedia's Kryptos article ties the auction to his 80th birthday; by the birth date above
  that is 14 November 2025, while the sale closed on 20 November 2025.

---

## 5. Hand systems of the Scheidt era (paper and pencil)

Primary source: US Army Field Manual 34-40-2, *Basic Cryptanalysis*, 13 September 1990 (the same year as Kryptos). Index:
https://irp.fas.org/doddir/army/fm34-40-2/ ; searchable OCR text:
https://archive.org/download/fm-34-40-2-basic-cryptanalysis/FM_34-40-2_Basic_Cryptanalysis_djvu.txt . Paragraph numbers
below are the manual's own. The manual's statistic is the "delta IC" = IC x 26: plaintext of 50-200 letters usually gives
1.50-2.00 (long text 1.73), random text 0.75-1.25 (para 2-15). K4's IC of 0.0361 is a delta IC of 0.94. [HIGH]

What Scheidt himself used: Wikipedia, citing a CIA profile, says his CIA work was mostly one-time-pad paper systems
(https://en.wikipedia.org/wiki/Edward_Scheidt) [MED]; a search result for the archived 2008 CIA profile reports him saying
they used "one-time pads and tape" (page not readable here) [LOW].

**Numerically keyed columnar transposition, single and double** (FM 34-40-2 paras 11-1, 11-2, 12-1, 12-3, 13-3) [HIGH].
Write the text in rows under a key word; number the key's letters alphabetically (repeated letters numbered left to right);
take the columns out in that order. Double transposition runs the process twice. Rectangles may be completely filled
(often padded with X nulls) or incompletely filled. Marks: letter frequencies identical to plaintext; monographic IC in the
plaintext range, digraphic IC low; no repeats longer than two or three letters; at the right width every row has about 40
percent vowels (A E I O U Y); with complete rectangles the width divides the length. Solved by anagramming columns; hard
cases (double transposition, large grilles) fall when several messages share length and key. K4 fails the frequency mark,
as the repo already records, so this can only be one layer of something else.

**Grille ("mask") transposition** (para 11-1d) [HIGH]. A card with cut-out holes is laid over the worksheet, rotated or
turned over between fills, and the text is then taken off by rows or columns; or the text is written plainly and read out
through the holes. The manual's own word for the card is "mask". Marks: same as any transposition; the manual says it is
hard to identify at first sight. Note: this is one documented, period meaning of "masking" in US Army usage. Scheidt's
phrase about masking English may or may not use the word this way (my observation, not a sourced link).

**Monome-dinome, i.e. the straddling checkerboard** (paras 5-2, 5-3c, 5-7) [HIGH]. A grid with ten column digits; one row
has no row label, so its letters become single digits, and the other rows are labelled with digits whose own cells in the
single-digit row are left blank, so the decipherer always knows whether a digit stands alone or opens a pair. Output is a
digit stream, usually sent in fives and padded with zeros. Marks: the digits used as row labels are far more frequent than
the rest (the manual's example has 0 and 9 at 33 and 53 against 6-25 for the others); repeats fall at odd as well as even
intervals, which rules out a plain two-digit system; message length need not be even. Attack: guess the row digits from
frequency, split the stream, then solve as a simple substitution.

**VIC-style: checkerboard plus chain addition plus two transpositions** [MED]. David Kahn, "Number One From Moscow",
*Studies in Intelligence* (CIA): https://www.cia.gov/resources/csi/studies-in-intelligence/archives/vol-5-no-4/number-one-from-moscow/
(page reached; article body is a PDF that was not read). Procedure as summarised from Kahn at
https://en.wikipedia.org/wiki/VIC_cipher : the agent memorises a phrase of 20 or more letters, a date and a one- or
two-digit personal number; a random five-digit group is chosen per message. Chain addition (add neighbouring digits mod 10,
append, repeat) stretches these into digit rows that fix a ten-digit checkerboard header and two transposition keys. The
board gives single digits to eight frequent letters and two-digit values to the rest. The digit text is padded to a
multiple of five, put through an ordinary keyed columnar transposition and then a second one whose rectangle is filled
irregularly around triangular areas. The plaintext is cut at a random point and the halves swapped, with a start marker;
the five-digit group is hidden at a position fixed by the date. Marks: ciphertext is digits in fives, nearly flat digit
frequencies, no repeats, no period. Kahn's name for it: a straddling substitution superenciphered by a modified double
transposition. It was not broken until the agent defected in 1957. This is a Soviet system; it shows what one trained
person could do on paper, not CIA practice. The repo has already tested chain addition in letters.

**One-time pad, letter or digit arithmetic** (FM 34-40-2 para 10-2; CIA Museum,
https://www.cia.gov/legacy/museum/artifact/one-time-pads) [HIGH]. Key from a pad is combined with the text one character at
a time through an alphabet square (letters) or by digit addition (the CIA pads shown hold five-digit groups); pads come in
matched pairs, each sheet used once and destroyed; CIA pads were paper, silk or flammable film, down to postage-stamp
size. Marks: delta IC near 1.00, no repeats, no period, and nothing to attack unless key is reused; reused key shows as
"depth" between messages (para 10-3). A 97-letter text keyed this way with a destroyed pad is unsolvable by analysis, which
is why the repo treats "random key" as the null hypothesis, not as an idea.

**Book or quotation key (running key)** (paras 10-2, 10-3) [HIGH]. Same square, but the key is a text passage both sides
hold. The manual calls it "relatively unsecure" because the key is orderly, and lists "plaintext used as the source of
keys" as one of three cases where a long-key system is solvable: partly recovered key is recognisable as language. Marks:
delta IC near 1.0 but slightly above random; key letters recovered from a crib read as words. The repo covers running keys;
the two Carter files give it new key text.

**Aperiodic use of a small set of alphabets** (para 10-1) [HIGH]. Three hand methods that hide the period of a key word:
(a) change alphabet at each word, not each letter; (b) "numerically keyed": number the key word's letters alphabetically
and let each number say how many letters in a row the matching alphabet enciphers (the manual's key BLACK gives runs of
2, 5, 1, 3, 4, then repeats); (c) an "interruptor": use the alphabets in rotation but jump back to the first whenever a
chosen plaintext (or ciphertext) letter occurs. Marks: (a) and (b) leave runs of letters under one alphabet, so repeats and
word patterns survive and a known alphabet set is broken by the generatrix method; (c) makes every word that starts with the
interruptor letter encipher identically from its second letter on. The repo lists interrupted keys and per-sentence
restarts as dead; variant (b), run lengths taken from the key word's alphabetical ranks, is not named in the repo files
read (CLUES.md, dead-ends not fully read), so check before treating it as new.

**Nulls and variants as "masking"** (paras 5-3d, 6-6e, 12-1) [HIGH for what the manual says]. The manual uses nulls three
ways: X's to pad a transposition rectangle; a null letter put between doubled letters before Playfair (so Playfair
ciphertext pairs never show a doubled letter); and "variants", several cipher values per plaintext letter, most for the
commonest letters (its example gives E, T, O eight values each), so that frequencies flatten and repeated words stop
repeating. Marks: variant systems show flat frequencies with more distinct symbols than letters; in a 26-letter ciphertext
that is impossible without going to pairs or digits. Friedman's *Military Cryptanalysis IV* (NSA,
https://media.defense.gov/2021/Jul/01/2002754520/-1/-1/0/MIL_CRYPT_IV.PDF) is reported to say nulls add only slight
security; that came from a search snippet and the document was not read. [LOW]

**Not found in citable form:** a declassified CIA manual giving its agents' 1980s hand procedure step by step; an NSA
document describing the DIANA one-time-pad table (the repo already has the table itself); any statement of which of these
Scheidt actually showed Sanborn beyond what `research_notes/sanborn_scheidt_methods.md` holds.
