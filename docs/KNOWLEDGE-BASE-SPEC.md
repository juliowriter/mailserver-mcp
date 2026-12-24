# AI Project Knowledge Base — Specification

A structured documentation system for AI-assisted development. The AI navigates a 3-hop retrieval pattern — `CLAUDE.md → INDEX.md → DOCUMENT.md` — to gather precise context before executing tasks.

---

## 1. Directory Structure

```
PROJECT_ROOT/
  CLAUDE.md                           # Root index + AI behavioral instructions
  docs/
    KNOWLEDGE-BASE-SPEC.md            # This spec (portable, project-agnostic)
    {category-name}/
      INDEX.md                        # Category index: lists & describes all docs
      {DOCUMENT-NAME}.md              # Individual knowledge documents
    project_notes/                    # Operational logs (optional, independent system)
      bugs.md
      decisions.md
      key_facts.md
      issues.md
```

---

## 2. Naming Conventions

### Category Folders
- Lowercase, hyphen-separated, 1–3 words
- Name describes the domain, not the document type
- Examples: `environments`, `flow-designer`, `white-label`, `database`, `authentication`
- Avoid generic names: `misc`, `general`, `other`, `docs`

### Document Files
- UPPERCASE, hyphen-separated, `.md` extension
- Examples: `ABOUT.md`, `API.md`, `SCHEMA.md`, `SETUP.md`
- Use standard names consistently across categories:

| Name | Purpose |
|------|---------|
| `ABOUT.md` | Overview/introduction to the category topic |
| `API.md` | API endpoints, routes, parameters, responses |
| `SCHEMA.md` | Data models, database tables, column definitions |
| `SETUP.md` | Installation and configuration steps |
| `ARCHITECTURE.md` | System design, component relationships, file structure |
| `TROUBLESHOOTING.md` | Common problems and solutions |
| `INDEX.md` | Category index (required, exactly one per folder) |

Custom names are fine when standard names don't fit (e.g., `ENGINE-PLAN.md`, `DEPLOYMENT.md`).

---

## 3. CLAUDE.md Format

CLAUDE.md is the root entry point. It serves two roles: AI behavioral instructions and the knowledge base index. Keep it **under 100 lines** — it is read at the start of every task.

### Required Sections

```markdown
# {Project Name} - Project Configuration

## Build & Deploy
{Essential commands: build, restart, check status, view logs}

## Knowledge Base

Navigate `docs/` for detailed context before executing tasks.

| Category | Path | Covers |
|----------|------|--------|
| {Name} | `docs/{folder}/` | {What this category contains — be specific} |
| ... | ... | ... |

### Retrieval Protocol
1. Read this file to identify which categories are relevant to the task
2. Read `INDEX.md` of each relevant category
3. Read the specific documents identified by the INDEX
4. Execute the task
5. Update docs if anything changed (new API, schema change, new feature, etc.)

## Project Notes
{Links to operational logs: bugs.md, decisions.md, etc.}
```

### Rules
- The category table must list **every** folder in `docs/` (except `project_notes/` which gets its own section)
- Never put detailed technical content in CLAUDE.md — that belongs in the knowledge base
- Build commands stay here because they're needed on nearly every task
- "Covers" descriptions must be specific enough for the AI to decide relevance

---

## 4. INDEX.md Format

Each category folder has exactly one INDEX.md. It lists every document with a description specific enough for the AI to decide whether to read it. Keep **under 50 lines**.

```markdown
# {Category Name}

{One sentence describing what this category covers.}

## Documents

| Document | Description |
|----------|-------------|
| [ABOUT.md](ABOUT.md) | Overview of {topic}: what it is, how it works, key concepts |
| [API.md](API.md) | REST endpoints for {topic}: routes, parameters, request/response examples |
| [SCHEMA.md](SCHEMA.md) | Database tables for {topic}: CREATE statements, column definitions, enums |

## Quick Reference
{Optional: 3–5 bullet points of the most frequently needed facts.
This saves the AI from reading a full document for common lookups like IPs, ports, or URLs.}
```

### Rules
- Descriptions must be specific. Bad: "Technical details." Good: "Database schema for cs_* tables including column definitions and JSON field structures."
- Quick Reference is optional but valuable for categories with frequently accessed facts (IPs, ports, URLs, credentials patterns)
- Every `.md` file in the folder (except INDEX.md itself) must appear in the table

---

## 5. Document Format

Individual documents are plain Markdown. No required frontmatter.

```markdown
# {Document Title}

{1–2 sentence summary: what this document covers and when to reference it.}

---

## {Section Heading}
{Content}

## {Section Heading}
{Content}
```

### Guidelines
- **Start with a summary sentence.** The AI may read only the first few lines to confirm relevance.
- **Use tables** for structured data (schemas, API endpoints, config values, server details).
- **Use code blocks** for commands, SQL, config examples.
- **Maximum ~500 lines.** If a document grows beyond this, split it into two documents and update INDEX.md.
- **No "last updated" metadata.** File modification timestamps serve this purpose.
- **Be authoritative.** These documents are the source of truth. Don't hedge or include outdated alternatives.

---

## 6. When to Create, Split, or Merge

### Create a new category when:
- The topic has 3+ distinct documents (or will soon)
- The topic represents a separable system/feature that someone might work on independently
- Existing categories would become confusing if the content were added

### Add to an existing category when:
- The content directly extends an existing document (add a section, not a new file)
- The topic is closely related and would only produce 1–2 documents

### Split a document when:
- It exceeds ~500 lines
- It covers two clearly separable topics that are referenced independently

### Merge documents when:
- Two documents in the same category substantially overlap
- One document is too thin to justify its own file (< 20 lines of real content)

---

## 7. Update Protocol

After completing work that changes project knowledge:

| Change Type | Action |
|-------------|--------|
| API added/modified | Update or create the relevant `API.md` |
| Schema changed | Update or create the relevant `SCHEMA.md` |
| New feature/component | Add document to appropriate category, update `INDEX.md` |
| New category needed | Create folder + `INDEX.md`, update CLAUDE.md table |
| Bug fixed with lesson | Add to `docs/project_notes/bugs.md` |
| Architectural decision | Add to `docs/project_notes/decisions.md` |
| Config/infra changed | Update the relevant environment document |

### Rules
- **Never update docs speculatively.** Only update when work is completed and verified.
- **Update INDEX.md** whenever a document is added, removed, or significantly changes scope.
- **Update CLAUDE.md** only when categories are added or removed.

---

## 8. Relationship to Auto-Memory (MEMORY.md)

If the project uses Claude's auto-memory system, these two systems serve different purposes:

| System | Purpose | Written by | Audience |
|--------|---------|------------|----------|
| **Knowledge Base** (`docs/`) | Curated project reference | Human and AI deliberately | Anyone working on the project |
| **Auto-memory** (`MEMORY.md`) | Operational shortcuts, gotchas | AI automatically | AI only (session context) |

**Rule of thumb:** If information is referenced across multiple tasks or by multiple people, it belongs in the knowledge base. If it's a personal note about a tricky workaround discovered during a session, it belongs in auto-memory.

Over time, valuable auto-memory entries should be promoted into the knowledge base.

---

## 9. Adopting This Spec in a New Project

1. Copy this file to `docs/KNOWLEDGE-BASE-SPEC.md`
2. Identify 3–5 category domains for your project
3. Create each category folder with an `INDEX.md`
4. Migrate existing documentation into the appropriate categories
5. Rewrite `CLAUDE.md` to include the knowledge base table and retrieval protocol
6. Delete or archive the original scattered documentation files
7. Verify by walking a sample task through the 3-hop retrieval pattern
