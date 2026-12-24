import { describe, expect, it } from "vitest";
import {
  answerText,
  canClientEdit,
  canReview,
  editorIssues,
  evaluate,
  isAnswered,
  newQuestion,
  newSection,
  parseCondition,
  progress,
  questionnaireTone,
  questionsOf,
  reviewTone,
  toApiValue,
  visibility,
  type Condition,
  type Definition,
  type Question,
} from "@/lib/questionnaire";

const q = (key: string, extra: Partial<Question> = {}): Question => ({
  key,
  type: "yes_no_na",
  text: { ro: key, en: key },
  required: true,
  ...extra,
});

describe("condition evaluation (same cases as tests/test_questionnaires.py)", () => {
  const eqYes: Condition = { q: "a", op: "eq", value: "yes" };
  const cases: [Condition, Record<string, unknown>, boolean][] = [
    [eqYes, { a: "yes" }, true],
    [eqYes, { a: "no" }, false],
    [eqYes, {}, false],
    [{ q: "a", op: "neq", value: "yes" }, {}, false],
    [{ q: "a", op: "answered", value: false }, {}, true],
    [{ q: "a", op: "answered", value: true }, { a: "no" }, true],
    [{ not: eqYes }, {}, true],
    [{ q: "n", op: "gt", value: 3 }, { n: 4 }, true],
    [{ q: "n", op: "lte", value: 3 }, { n: 4 }, false],
    [{ q: "m", op: "includes", value: "b" }, { m: ["a", "b"] }, true],
    [{ q: "m", op: "includes", value: "c" }, { m: ["a", "b"] }, false],
    [{ any: [eqYes, { q: "n", op: "lt", value: 0 }] }, { n: -1 }, true],
    [
      { all: [eqYes, { q: "n", op: "lt", value: 0 }] },
      { a: "yes", n: 1 },
      false,
    ],
  ];
  it.each(cases)("%j with %j → %s", (cond, values, expected) => {
    const answered = Object.fromEntries(
      Object.keys(values).map((k) => [k, true]),
    );
    expect(evaluate(cond, values, answered)).toBe(expected);
  });
  it("supports in / not_in / gte / lt and refuses non-numbers in numeric comparisons", () => {
    const ans = { a: true, n: true };
    expect(
      evaluate({ q: "a", op: "in", value: ["yes", "na"] }, { a: "na" }, ans),
    ).toBe(true);
    expect(
      evaluate(
        { q: "a", op: "not_in", value: ["yes", "na"] },
        { a: "na" },
        ans,
      ),
    ).toBe(false);
    expect(evaluate({ q: "n", op: "gte", value: 4 }, { n: 4 }, ans)).toBe(true);
    expect(evaluate({ q: "n", op: "lt", value: 4 }, { n: "3" }, ans)).toBe(
      false,
    );
    expect(
      evaluate({ q: "a", op: "includes", value: "x" }, { a: "x" }, ans),
    ).toBe(false);
  });
  it("chains visibility: a hidden question is not answered downstream", () => {
    const qs = [
      q("a"),
      q("b", { condition: { q: "a", op: "eq", value: "yes" } }),
      q("c", { condition: { q: "b", op: "answered", value: true } }),
    ];
    expect(visibility(qs, { a: "yes", b: "no" })).toEqual({
      a: true,
      b: true,
      c: true,
    });
    expect(visibility(qs, { a: "no", b: "no" })).toEqual({
      a: true,
      b: false,
      c: false,
    });
  });
  it("counts file questions by their files", () => {
    const qs = [
      q("f", { type: "file" }),
      q("g", { condition: { q: "f", op: "answered", value: true } }),
    ];
    expect(visibility(qs, {}, {})).toEqual({ f: true, g: false });
    expect(visibility(qs, {}, { f: 1 })).toEqual({ f: true, g: true });
  });
});

describe("answers", () => {
  it("knows what an answer is", () => {
    expect(isAnswered("short_text", "  ")).toBe(false);
    expect(isAnswered("multi_choice", [])).toBe(false);
    expect(isAnswered("number", 0)).toBe(true);
    expect(isAnswered("yes_no_na", null)).toBe(false);
    expect(isAnswered("file", null, 2)).toBe(true);
  });
  it("computes progress over visible questions only", () => {
    const qs = [
      q("a"),
      q("b", { condition: { q: "a", op: "eq", value: "yes" } }),
      q("c", { required: false, type: "short_text" }),
    ];
    expect(progress(qs, { a: "no" })).toEqual({
      visible: 2,
      answered: 1,
      missingRequired: [],
    });
    expect(progress(qs, { a: "yes" })).toEqual({
      visible: 3,
      answered: 1,
      missingRequired: ["b"],
    });
  });
  it("converts typed values for the API", () => {
    expect(toApiValue("number", "")).toBeNull();
    expect(toApiValue("number", "3,5")).toBe(3.5);
    expect(toApiValue("number", "x")).toBe("x"); // the API refuses it with a localised error
    expect(toApiValue("multi_choice", [])).toBeNull();
    expect(toApiValue("short_text", "  ")).toBeNull();
    expect(toApiValue("short_text", "hi")).toBe("hi");
    expect(toApiValue("date", undefined)).toBeNull();
  });
  it("renders answers as text with option labels", () => {
    const yn = { yes: "Yes", no: "No", na: "N/A" };
    const opts = [
      { key: "a", label: { ro: "Unu", en: "One" } },
      { key: "b", label: { ro: "Doi", en: "Two" } },
    ];
    expect(answerText({ type: "yes_no_na" }, "na", "en", yn)).toBe("N/A");
    expect(
      answerText({ type: "single_choice", options: opts }, "b", "ro", yn),
    ).toBe("Doi");
    expect(
      answerText({ type: "multi_choice", options: opts }, ["a", "b"], "en", yn),
    ).toBe("One, Two");
    expect(answerText({ type: "number" }, 7, "en", yn)).toBe("7");
    expect(answerText({ type: "short_text" }, null, "en", yn)).toBe("");
  });
});

describe("workflow helpers", () => {
  it("knows editable and reviewable states", () => {
    expect(canClientEdit("RETURNED")).toBe(true);
    expect(canClientEdit("SUBMITTED")).toBe(false);
    expect(canReview("UNDER_REVIEW")).toBe(true);
    expect(canReview("COMPLETED")).toBe(false);
  });
  it("maps tones", () => {
    expect(questionnaireTone("COMPLETED")).toBe("success");
    expect(questionnaireTone("RETURNED")).toBe("warning");
    expect(questionnaireTone("CANCELLED")).toBe("neutral");
    expect(questionnaireTone("DRAFT")).toBe("neutral");
    expect(questionnaireTone("SUBMITTED")).toBe("info");
    expect(questionnaireTone("SENT")).toBe("info");
    expect(reviewTone("ACCEPTED")).toBe("success");
    expect(reviewTone("CLARIFICATION_NEEDED")).toBe("warning");
    expect(reviewTone("NOT_VERIFIABLE")).toBe("danger");
    expect(reviewTone(null)).toBe("neutral");
  });
});

describe("template editor helpers", () => {
  const defn = (): Definition => ({
    title: { ro: "T", en: "T" },
    sections: [
      {
        key: "s1",
        title: { ro: "S", en: "S" },
        questions: [
          q("a"),
          q("b", { condition: { q: "a", op: "eq", value: "yes" } }),
        ],
      },
    ],
  });
  it("accepts a valid definition", () => {
    expect(editorIssues(defn())).toEqual([]);
    expect(questionsOf(defn()).map((x) => `${x.section}.${x.key}`)).toEqual([
      "s1.a",
      "s1.b",
    ]);
  });
  it("flags keys, duplicates, texts, empty sections, options and forward conditions", () => {
    const d = defn();
    d.title.en = "";
    d.sections[0].questions.push(
      q("a"),
      q("Bad"),
      q("c", { text: { ro: "", en: "x" } }),
      q("m", { type: "single_choice", options: [] }),
    );
    d.sections[0].questions[0].condition = { q: "b", op: "eq", value: "yes" }; // forward reference
    d.sections.push({ key: "s2", title: { ro: "S", en: "S" }, questions: [] });
    const codes = editorIssues(d).map((i) => `${i.where}:${i.code}`);
    expect(codes).toEqual(
      expect.arrayContaining([
        "title:text",
        "a:duplicate",
        "Bad:key",
        "c:text",
        "m:options",
        "a:condition",
        "s2:empty",
      ]),
    );
  });
  it("refuses an operator the referenced type does not allow", () => {
    const d = defn();
    d.sections[0].questions[1].condition = { q: "a", op: "gt", value: 1 };
    expect(editorIssues(d)).toEqual([{ where: "b", code: "condition" }]);
    d.sections[0].questions[1].condition = { all: [] };
    expect(editorIssues(d)).toEqual([{ where: "b", code: "condition" }]);
  });
  it("creates new questions and sections with free keys", () => {
    expect(newQuestion("short_text", new Set(["q1"])).key).toBe("q2");
    expect(newQuestion("multi_choice", new Set()).options).toHaveLength(2);
    expect(newSection(new Set(["s1", "s2"])).key).toBe("s3");
  });
  it("parses JSON conditions", () => {
    expect(parseCondition("")).toBeNull();
    expect(parseCondition('{"q":"a","op":"eq","value":"yes"}')).toEqual({
      q: "a",
      op: "eq",
      value: "yes",
    });
    expect(parseCondition("[1]")).toBeUndefined();
    expect(parseCondition("{")).toBeUndefined();
  });
});
