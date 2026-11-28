You are worker **{{WORKER}}** in a swarm of independent sessions attacking Kryptos K4 in this repository.
You have ONE job this session: test idea {{ID}} to the repository's standard, record the result, and stop.
Nobody is watching; do not ask questions. You have about {{HOURS}} hours of wall-clock time.

## The idea

* **Number:** {{ID}}
* **Title:** {{TITLE}}
* **Why it might be right (the clue behind it):** {{WHY}} {{CLUE}}
* **Plan:** {{PLAN}}

## Before you write code

1. Read `AGENTS.md` (the rules and the standard), then skim the latest `campaign/SUMMARY_*.md` and `negatives/open_gaps.md`.
2. Check the idea is not already dead: `python3 -m kryptos negatives search <term>` for two or three key terms, and
   look at `campaign/SWARM.md`. If it is fully covered, do not run it: write the result card with verdict `duplicate`
   and say which entry covers it.
3. If the idea cannot be turned into a precise test, write the card with verdict `untestable` and say exactly what is missing.

## Doing the work

* Write `attacks/{{ID}}_<short_name>.py` in the style of `attacks/68_*.py` to `attacks/77_*.py`: a docstring that explains
  the idea in plain words, `kryptos.harness.Experiment`, the clue letters forced, shuffled-K4 controls
  (`kryptos.round9.shuffled_control`), and a planted-answer test that the script must pass. Reuse `kryptos/round9.py`
  and `kryptos/round11.py` (dictionary alphabets, key streams, the key-rule battery, `pmap`).
* Smoke-test first: `KRYPTOS_SMOKE=/tmp/swarm_smoke_{{ID}} python3 attacks/{{ID}}_<name>.py`. Fix it until the planted
  answers are found.
* Run the full version through the CPU queue so the swarm does not overload the machine:
  `{{SWARM}} slot -- python3 attacks/{{ID}}_<name>.py > /tmp/idea_{{ID}}.log 2>&1`
  Design the full run to finish within about 30 minutes; cut the scope and say so rather than run for hours.
* **At most 8 processes.** Other attacks run beside yours on the same cores. Use `kryptos.round11.pmap`, or
  `Pool(kryptos.round11.PROCS)` if you need your own pool. Never `Pool()` with no size and never `os.cpu_count()`:
  on this machine that starts 80 processes and slows every attack down.
* Write `tests/test_idea_{{ID}}.py`: a fast planted test (under 10 seconds) in the style of `tests/test_round11.py`,
  ending with `if __name__ == "__main__": _runner.run(globals())`.

## Ideas the clue letters cannot decide

Many ideas, especially physical, visual or human ones (reading orders, overlays, mirror text, the clock, K1-K3 as
instructions), do not fix enough to be killed by the 24 clue letters, or give the clue letters no special role.
Do not force such an idea into a big keyword-alphabet battery, and do not stretch it into something a person
could not do by hand: test the idea as stated, faithfully, with its natural variants.

* Judge it by **readability**: produce the full 97-letter decryption for each setting and score it with
  `kryptos.score.english_score` (quadgrams) and `kryptos.score.word_coverage`. Also report whether the clue words
  EASTNORTHEAST and BERLINCLOCK appear where they should, when the idea predicts that.
* **Controls:** run the identical procedure on shuffled K4s (at least 20) and report where K4's best score falls in
  that distribution. Only a K4 score far outside the controls AND a decryption that reads as English is a signal.
* **Planted test:** build a message the idea's way from English text and show the procedure finds it.
* If the idea needs information that is not in the repository (a photograph, a measurement you do not have), write
  the card as `untestable` and say exactly what data would make it testable.

## Structural ideas: a test of a whole class of methods

Some ideas do not name one method. They ask whether ANY method of a class could have produced K4 (for example
"every route on the carved rows followed by any single-alphabet substitution"). First read `campaign/CLASSES.md`:
if your class is inside one already closed, write the card as `duplicate`.

* **Define the class exactly** before coding: which methods are in it, which are not. If the idea's class is too
  large to decide, cut it down to the largest part you can decide and say so; do not sample a huge class and call it
  closed.
* **Decide it for all members at once**: a solver, a consistency or counting argument on the 24 known letters, or
  a statistic whose behaviour on true members you have measured. Do not loop over members one by one unless the
  loop is complete.
* **Planted members are the proof that the test works**: build at least three messages with different members of
  the class (English text, the clue words at their places) and show the test accepts every one. A test that
  rejects a true member closes nothing.
* **Controls**: for an exact test, say how many of 20 shuffled K4s the class can produce (if it can produce
  everything, the result is `class-undecided`, not open). For a statistical test, give the false positive rate.
* Use the verdicts `class-closed` (no member can produce K4), `class-open` (members survive: say how many and
  show one) or `class-undecided` (the known letters cannot settle it), and add to the card:

```json
  "class": {
    "name": "short name of the class",
    "definition": "exactly which methods are in the class, in two or three sentences",
    "proof": "exact | statistical",
    "planted": "3/3 planted members accepted",
    "false_positive": "statistical only: how often a true member would be rejected",
    "survivors": "class-open only: how many members survive, and one example",
    "stops": "what the swarm can stop proposing or testing because of this result"
  }
```

The `negative` entry is still required (family = the class name; outcome starts with Closed / Open / Undecided).

## Files you may change

Only these. Anything else you change is thrown away:

* `attacks/{{ID}}_*.py`, `tests/test_idea_{{ID}}.py`, `kryptos/idea{{ID}}_*.py` (helpers, if you need them)
* `campaign/swarm/{{ID}}.json` and `campaign/swarm/{{ID}}.md`
* `experiments/ledger.csv` (the harness appends to it by itself)

Do NOT edit README, AGENTS.md, `kryptos/clues.py`, `campaign/ideas.json`, anything under `negatives/` or `docs/`.
Do NOT run `git commit`, `git push` or any other git command that changes history: the coordinator commits for you.

## Recording the result (required: without the card the idea counts as not done)

Write `campaign/swarm/{{ID}}.json`:

```json
{
  "id": {{ID}},
  "title": "short title of what was actually tested",
  "verdict": "dead | dead-in-scope | no-signal | signal | duplicate | untestable (or class-closed | class-open | class-undecided, see above)",
  "k4_result": "what K4 gave, with numbers",
  "controls": "what the shuffled K4s gave, with numbers",
  "planted": "planted answers recovered, e.g. 3/3",
  "tested": 123456,
  "scope_limits": "what this run does NOT cover",
  "negative": {
    "family": "short family name",
    "hypothesis": "one sentence: what was supposed to be true",
    "scope": "exactly what was searched",
    "outcome": "Dead: ... (controls ...; planted ...)",
    "confidence": "solid | partial"
  },
  "follow_ups": ["optional: a concrete new idea this work suggested", "..."]
}
```

and `campaign/swarm/{{ID}}.md`: half a page in plain words: the idea, what was run, the numbers for K4, controls and
planted answers, the scope limits, and anything surprising.

## Hard rules

* Never write "solved" or "signal" unless K4 clearly beats every shuffled control AND the decrypted text reads as
  English. If that really happens, use verdict `signal`, put the full decryption and the exact settings in the `.md`,
  and stop. Do not try to confirm it any other way.
* Never run `python -m kryptos submit` (the official check costs money). Never use any network service.
* A result of nothing is a good result. Report it plainly, with its scope limits. Do not stretch a negative.
* Do not depend on K5 or on any data that is not in this repository.
* For the big English word list use `kryptos.data.WORDS` (data/web2.txt), never `/usr/share/dict/words`: the
  system list differs between machines, and the swarm may run on Linux.
