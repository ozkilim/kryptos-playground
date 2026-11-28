# Classes of method: what is proven

One entry per structural test (a test of every method in a class at once, not of one method). Built by
`swarm/record.py` from the result cards; do not edit. Details in `campaign/swarm/<idea>.md`.

**Closed** = no method in the class can produce K4 with the known letters in place: do not propose or test
members of it. **Open** = members survive. **Undecided** = the known letters cannot settle it.

## Closed

- **single grid, fixed king-move step, rows/columns re-stacked** (idea 184, exact, planted 6/6 planted members accepted). One letter grid (any arrangement of the letters on its cells, spare cells blank), used as a one-letter code: the cipher letter is the letter one fixed king move (with wrap) from the plain letter. Between letters the rows of the grid, or its columns, may be re-stacked in any way at all. Proven by hand for every such method (any grid shape with at least 2 rows and 2 columns, any schedule); checked by an exact solver for 15 shapes of 25-30 cells, 8 steps, blocks of 1-8 letters, every block start, and the schedules Phillips, sink, bubble, walk, rotate and every two-row swap from every starting square. *So:* Any Phillips-type idea: one grid read as a one-letter code by a fixed neighbour step (down-right, right, down, any king move, with wrap), whatever is done to the order of its rows and columns during the message. More generally any one-letter code in which a letter can never stand for itself (like Enigma) is out, because K4 has S=S at letter 33 and K=K at letter 74.
- **flipped see-through chart over a second chart** (idea 185, exact, planted 8/8 planted members accepted). Two charts, each holding the 26 letters once in a grid; cipher letter = the letter of the bottom chart under the plain letter of the top sheet, the top sheet being laid as-is, flipped left-right, flipped top-bottom or turned half round (a square also flipped on a diagonal or quarter-turned). Members decided: (a) any grid whose positions are the 4 rectangle flips (1x26, 2x13, 2x14, 2x15, 3x9, 3x10, 4x7, 5x6, 6x6), both charts arbitrary, ANY sequence of positions; (b) 6x6 with all 8 positions, both charts arbitrary, positions following a repeating list of length 1-7 or constant within each clue word. *Survivors:* none in the closed part; outside it, 6x6 with 8 positions fits at period 8 (2000+ lists) and with a free position, as do 14/50 and 42/50 shuffled K4s. *So:* Stop proposing flip/mirror/half-turn overlays of two letter charts on rectangles (any chart fillings, any flip schedule): impossible. A square with quarter turns needs a list of 8+ positions or a free choice, where the clue letters cannot decide; only a concrete rule for the positions plus concrete charts would be testable.

## Open

- (none yet)

## Undecided

- (none yet)
