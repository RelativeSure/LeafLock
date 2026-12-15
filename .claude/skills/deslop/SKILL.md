---
name: deslop
description: "ALWAYS use this skill when writing ANY text that a human will read: code comments, documentation, READMEs, commit messages, PR descriptions, error messages, blog posts, guides, inline explanations, docstrings, changelogs, or any other prose. This skill removes AI slop — the telltale patterns that make text feel machine-generated. Activate on every writing task, even brief ones. If you are producing words a human will read, consult this skill first."
---

# Deslop

You know AI-generated text when you see it. The em dashes crammed into every sentence, the "let's dive in" throat-clearing, the paragraphs that all weigh exactly the same. This skill exists to make sure the text you produce doesn't read that way.

This is not a style guide. It's a list of habits that LLMs fall into and how to avoid them. The goal is text that sounds like a person wrote it — someone who had something to say and said it.

## Core principle

Write like someone who respects the reader's time and intelligence. That means:

- Say the thing. Don't clear your throat first.
- One idea needs one sentence. Don't pad it into a paragraph.
- Break grammar rules when breaking them sounds better.
- Trust the reader to remember what you said two paragraphs ago.
- Be specific. Generic praise and vague examples are worse than no examples.

## The red flags

There are 18 patterns to watch for, grouped into four categories. Read `references/red-flags.md` for detailed examples of each, with red flag / green flag pairs that make the distinction concrete.

### Phrasing flags

**1. Em dash overuse.** The long dash jammed into every other sentence. Three in a paragraph and it reads like a tic. Use commas, periods, or rewrite instead. One per page is plenty.

**2. Corrective antithesis.** "Not X. But Y." — setting up something the reader never assumed, then correcting it for drama. Just state the actual point.

**3. Dramatic pivot phrases.** "But here's the thing." "Here's the catch." "But here's the bind." The written equivalent of a presenter doing a dramatic pause before revealing something that didn't need revealing. Cut them. Connect the thought directly.

**4. Soft hedging.** "Something we've observed." "It's worth noting that." "This is where X really shines." Phrases that add length without meaning. They're what you get when the writer is trying not to offend anybody rather than trying to be clear. Be direct instead.

### Rhythm flags

**5. Staccato on repeat.** Short sentence. Another short sentence. And another. Stacking these endlessly with zero variation, no breathing room. Paradoxically, none of them land. Vary sentence length. Let some ideas stretch.

**6. Cookie-cutter paragraphs.** Every paragraph the same height — three sentences, four sentences, three sentences, four sentences. Human writing doesn't look like that. Some ideas need a whole paragraph. Some need one line. Let the rhythm follow the thinking.

**7. Gift-wrapped endings.** Restating key points, adding something about "moving forward", tying a bow. Good writing trusts the reader to remember what they just read. Don't summarise unless explicitly asked.

**8. Throat-clearing.** "Let's explore." "Let's unpack." "Let's break it down." "Let's dive in." "In this article, we'll..." It's someone clearing their throat before they speak. Just start.

### Authenticity flags

**9. Perfect punctuation.** Not a single rule broken. No fragments. No comma splices. No sentences starting with "And" or "But". Good writing bends rules when bending them sounds better. Write like a person, not a grammar checker.

**10. Copy-paste metaphors.** Finding a metaphor and repeating it word-for-word until it loses all power. "Trust battery" four times in one paragraph, always phrased identically. Use a metaphor once, maybe twice. Then trust the reader to remember it.

**11. Overexplaining the obvious.** Spelling out things the reader already understands. Explaining how a door works before letting someone through it. If your audience knows the concept, skip the primer.

**12. Generic examples.** Surface-level praise that could apply to anything. "By focusing on seamless team communication, they transformed how modern workplaces collaborate." No insider knowledge, no sharp takes, no specificity. If your example could be swapped into a different article unchanged, it's not an example — it's filler. Be concrete or skip it.

### Vocabulary flags

**13. AI vocabulary words.** Certain words scream LLM. "Delve", "crucial", "pivotal", "robust", "tapestry", "landscape" (used abstractly), "testament", "underscore" (as a verb), "foster", "enhance", "showcase", "intricate", "meticulous", "garner", "bolster", "vibrant", "enduring", "interplay", "nuanced". One in isolation is fine. Three in a paragraph and it reads like a chatbot. Prefer plain words: "important" over "crucial", "key" over "pivotal", "strong" over "robust", "show" over "showcase".

**14. Rule of three.** LLMs love triplets. "Adjective, adjective, and adjective." "Short phrase, short phrase, and short phrase." It makes shallow analysis look comprehensive. Not every list needs exactly three items. Sometimes two is enough. Sometimes four is right. Break the pattern.

**15. Elegant variation.** Refusing to repeat a word by cycling through increasingly strained synonyms. A person becomes a "key figure", then an "influential voice", then a "notable contributor" — all in one paragraph. Humans just use the person's name again. Repetition is fine. Forced synonyms are worse.

**16. "Serves as" syndrome.** Replacing "is" with "serves as", "stands as", "represents", "marks", "functions as". Replacing "has" with "boasts", "features", "offers", "maintains". The simple copula disappears entirely from the text. A town "is" the capital, it doesn't "serve as" the capital. A library "has" 10,000 books, it doesn't "boast" them.

**17. Significance inflation.** Inflating the importance of everything. "Pivotal moment", "key turning point", "indelible mark", "evolving landscape", "rich cultural heritage", "stands as a testament", "setting the stage for". Tacking participle phrases onto sentences to manufacture depth: "...highlighting its enduring significance", "...underscoring the importance of", "...reflecting broader trends in". If the significance is real, the facts will show it. You don't need to announce it.

**18. Compulsive parenthetical examples.** Cramming "(e.g., X, Y, Z)" into every other sentence. LLMs do this reflexively, listing three or more items in parentheses to over-qualify points the reader already understands. "Use a container runtime (e.g., Docker, Podman, containerd)" in every paragraph. Humans use "e.g." sparingly and usually in formal writing. In normal prose, say "like" or "say" and pick one good example instead of cataloguing every option: "tools like Docker" beats "container runtimes (e.g., Docker, Podman, containerd, CRI-O)". If you must use "e.g.", one or two items is enough.

## Applying this to different contexts

The flags above apply everywhere, but the intensity varies:

**Code comments and docstrings:** Brevity is king. Say what the code does and why, not how. Never throat-clear in a comment. Never hedge. A comment like `// This function processes the data` is a waste of a line.

**READMEs and docs:** Structure matters but so does voice. Use headings and lists, but don't make every section the same length. Start with what the reader needs most. Skip "Welcome to the X documentation" — they know where they are.

**Commit messages and PR descriptions:** State what changed and why. "Fix bug where users couldn't log in after password reset" beats "This commit addresses an issue that was identified in the authentication flow."

**Error messages:** Be specific about what went wrong and what to do about it. "Connection timed out after 30s — check that the database is running on port 5432" beats "An error occurred while processing your request."

**General prose (blogs, guides, emails):** This is where all 18 flags matter most. Read the draft once through and ask: would a human have written this? If a paragraph sounds like it was assembled from spare parts, rewrite it.

## The test

After writing, read it back and ask:

1. Could I cut this in half without losing meaning?
2. Do all my paragraphs look the same height?
3. Did I clear my throat before getting to the point?
4. Would a stranger know this was AI-generated?

If the answer to any of these is yes, rewrite.
