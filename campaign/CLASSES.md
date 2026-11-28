# Classes of method: what is proven

One entry per structural test (a test of every method in a class at once, not of one method). Built by
`swarm/record.py` from the result cards; do not edit. Details in `campaign/swarm/<idea>.md`.

**Closed** = no method in the class can produce K4 with the known letters in place: do not propose or test
members of it. **Open** = members survive. **Undecided** = the known letters cannot settle it.

## Closed

- **single grid, fixed king-move step, rows/columns re-stacked** (idea 184, exact, planted 6/6 planted members accepted). One letter grid (any arrangement of the letters on its cells, spare cells blank), used as a one-letter code: the cipher letter is the letter one fixed king move (with wrap) from the plain letter. Between letters the rows of the grid, or its columns, may be re-stacked in any way at all. Proven by hand for every such method (any grid shape with at least 2 rows and 2 columns, any schedule); checked by an exact solver for 15 shapes of 25-30 cells, 8 steps, blocks of 1-8 letters, every block start, and the schedules Phillips, sink, bubble, walk, rotate and every two-row swap from every starting square. *So:* Any Phillips-type idea: one grid read as a one-letter code by a fixed neighbour step (down-right, right, down, any king move, with wrap), whatever is done to the order of its rows and columns during the message. More generally any one-letter code in which a letter can never stand for itself (like Enigma) is out, because K4 has S=S at letter 33 and K=K at letter 74.

## Open

- (none yet)

## Undecided

- (none yet)
