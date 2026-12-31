import assert from "node:assert/strict";
import test from "node:test";
import {
  evaluateCapsuleFrameFailures,
  findCapsuleFrame,
  measureCapsuleFrame,
} from "./home-phone-layout-measurements.mjs";

const EXPECTED_FORM_FACTORS = {
  "phone-portrait": "phone",
  "phone-landscape": "phone",
  tablet: "tablet",
};

const TARGET_BASELINES = {
  "phone-portrait": { marketplace: 0, assistant: 0, "elacity-player": 0 },
  "phone-landscape": { marketplace: 0, assistant: 0, "elacity-player": 0 },
};

function validSurface(overrides = {}) {
  return {
    viewport: { width: 390, height: 844 },
    overflow: false,
    targetCount: 4,
    smallTargets: [],
    smallText: [],
    ...overrides,
  };
}

function validLayout(overrides = {}) {
  return {
    sharedTheme: true,
    formFactor: "phone",
    ...overrides,
  };
}

function fakeMeasureSurface() {
  return validSurface();
}

function fakeFrame(url, { detached = false, waitForLoadState, evaluateImpl } = {}) {
  let evalCount = 0;
  return {
    url: () => url,
    isDetached: () => detached,
    ...(waitForLoadState ? { waitForLoadState } : {}),
    async evaluate(fn, arg) {
      evalCount += 1;
      if (evaluateImpl) {
        return evaluateImpl(fn, arg, evalCount);
      }
      return evalCount === 1 ? validSurface() : validLayout();
    },
  };
}

function evaluate(run, extra = {}) {
  return evaluateCapsuleFrameFailures(run, {
    expectedFormFactors: EXPECTED_FORM_FACTORS,
    targetBaselines: TARGET_BASELINES,
    minTargetPx: 44,
    ...extra,
  });
}

test("missing app frame fails across phone-portrait, phone-landscape, and tablet", async () => {
  const page = {
    frames: () => [
      fakeFrame("http://127.0.0.1:1234/apps/home/"),
      fakeFrame("http://127.0.0.1:1234/apps/home-gui/"),
    ],
  };
  const measured = await measureCapsuleFrame(page, "marketplace", {
    measureSurface: fakeMeasureSurface,
    minTarget: 44,
    minText: 12,
    timeoutMs: 0,
  });
  assert.equal(measured.capsule, null);
  assert.equal(measured.capsuleLayout, null);
  assert.equal(measured.capsuleMeasurement.status, "missing");
  assert.deepEqual(measured.capsuleMeasurement.observedFrames, [
    "http://127.0.0.1:1234/apps/home/",
    "http://127.0.0.1:1234/apps/home-gui/",
  ]);

  for (const profile of ["phone-portrait", "phone-landscape", "tablet"]) {
    const failures = evaluate({
      engine: "sample-engine",
      profile,
      surfaces: [{ surface: "window", target: "marketplace", ...measured }],
    });
    assert.equal(failures.length, 1);
    assert.match(failures[0], /missing app-frame measurement/);
    assert.match(failures[0], new RegExp(`${profile}/window:marketplace`));
  }
});

test("detached app frame is treated as missing and rejected", async () => {
  const page = {
    frames: () => [
      fakeFrame("http://127.0.0.1:1234/apps/marketplace/", { detached: true }),
    ],
  };
  assert.equal(findCapsuleFrame(page, "marketplace"), null);
  const measured = await measureCapsuleFrame(page, "marketplace", {
    measureSurface: fakeMeasureSurface,
    minTarget: 44,
    minText: 12,
    timeoutMs: 0,
  });
  assert.equal(measured.capsuleMeasurement.status, "missing");
  const failures = evaluate({
    engine: "sample-engine",
    profile: "phone-portrait",
    surfaces: [{ surface: "window", target: "marketplace", ...measured }],
  });
  assert.equal(failures.length, 1);
  assert.match(failures[0], /missing app-frame measurement/);
});

test("missing surface or layout fields fail even when capsuleMeasurement is absent or ok", () => {
  const cases = [
    { surface: "window", target: "marketplace", capsule: null, capsuleLayout: validLayout() },
    { surface: "window", target: "marketplace", capsule: undefined, capsuleLayout: validLayout(), capsuleMeasurement: { status: "ok", target: "marketplace" } },
    { surface: "assistant-face", target: "assistant", capsule: validSurface(), capsuleLayout: null },
    { surface: "assistant-face", target: "assistant", capsule: validSurface(), capsuleLayout: undefined, capsuleMeasurement: { status: "ok", target: "assistant" } },
    { surface: "window", target: "", capsule: validSurface(), capsuleLayout: validLayout() },
  ];
  for (const entry of cases) {
    const failures = evaluate({
      engine: "sample-engine",
      profile: "phone-portrait",
      surfaces: [entry],
    });
    assert.ok(failures.length >= 1, `expected failure for ${JSON.stringify(entry)}`);
  }
});

test("missing expected app target in run.surfaces fails the gate", () => {
  const failures = evaluate(
    {
      engine: "sample-engine",
      profile: "phone-portrait",
      surfaces: [
        {
          surface: "window",
          target: "marketplace",
          capsule: validSurface(),
          capsuleLayout: validLayout(),
          capsuleMeasurement: { status: "ok", target: "marketplace" },
        },
      ],
    },
    { expectedTargets: ["marketplace", "assistant"] },
  );
  assert.equal(failures.length, 1);
  assert.match(failures[0], /app:assistant: missing app-frame measurement/);
});

test("failed surface evaluation records error and fails the gate", async () => {
  const page = {
    frames: () => [
      fakeFrame("http://127.0.0.1:1234/apps/marketplace/", {
        evaluateImpl: (_fn, _arg, count) => {
          if (count === 1) throw new Error("execution context destroyed");
          return validLayout();
        },
      }),
    ],
  };
  const measured = await measureCapsuleFrame(page, "marketplace", {
    measureSurface: fakeMeasureSurface,
    minTarget: 44,
    minText: 12,
    timeoutMs: 0,
  });
  assert.equal(measured.capsuleMeasurement.status, "failed");
  assert.match(measured.capsuleMeasurement.error, /surface: execution context destroyed/);
  assert.equal(measured.capsule, null);

  const failures = evaluate({
    engine: "sample-engine",
    profile: "phone-portrait",
    surfaces: [{ surface: "window", target: "marketplace", ...measured }],
  });
  assert.equal(failures.length, 1);
  assert.match(failures[0], /failed app-frame measurement/);
  assert.match(failures[0], /execution context destroyed/);
});

test("failed layout evaluation records error and fails the gate", async () => {
  const page = {
    frames: () => [
      fakeFrame("http://127.0.0.1:1234/apps/marketplace/", {
        evaluateImpl: (_fn, _arg, count) => {
          if (count === 1) return validSurface();
          throw new Error("frame detached during layout check");
        },
      }),
    ],
  };
  const measured = await measureCapsuleFrame(page, "marketplace", {
    measureSurface: fakeMeasureSurface,
    minTarget: 44,
    minText: 12,
    timeoutMs: 0,
  });
  assert.equal(measured.capsuleMeasurement.status, "failed");
  assert.match(measured.capsuleMeasurement.error, /layout: frame detached during layout check/);
  assert.equal(measured.capsuleLayout, null);

  const failures = evaluate({
    engine: "sample-engine",
    profile: "phone-portrait",
    surfaces: [{ surface: "window", target: "marketplace", ...measured }],
  });
  assert.equal(failures.length, 1);
  assert.match(failures[0], /failed app-frame measurement/);
});

test("failed waitForLoadState marks measurement failed and fails the gate", async () => {
  const page = {
    frames: () => [
      fakeFrame("http://127.0.0.1:1234/apps/marketplace/", {
        waitForLoadState: async () => {
          throw new Error("domcontentloaded timeout");
        },
      }),
    ],
  };
  const measured = await measureCapsuleFrame(page, "marketplace", {
    measureSurface: fakeMeasureSurface,
    minTarget: 44,
    minText: 12,
    timeoutMs: 100,
  });
  assert.equal(measured.capsuleMeasurement.status, "failed");
  assert.match(measured.capsuleMeasurement.error, /load: domcontentloaded timeout/);

  const failures = evaluate({
    engine: "sample-engine",
    profile: "phone-portrait",
    surfaces: [{ surface: "window", target: "marketplace", ...measured }],
  });
  assert.equal(failures.length, 1);
  assert.match(failures[0], /failed app-frame measurement/);
});

test("malformed or null measurement results fail the gate", async () => {
  const malformedSurfaceCases = [
    null,
    { overflow: "no", smallTargets: [], smallText: [], targetCount: 1 },
    { overflow: false, smallTargets: "none", smallText: [], targetCount: 1 },
    { overflow: false, smallTargets: [], smallText: [], targetCount: Number.NaN },
  ];
  for (const badSurface of malformedSurfaceCases) {
    const page = {
      frames: () => [
        fakeFrame("http://127.0.0.1:1234/apps/marketplace/", {
          evaluateImpl: (_fn, _arg, count) => (count === 1 ? badSurface : validLayout()),
        }),
      ],
    };
    const measured = await measureCapsuleFrame(page, "marketplace", {
      measureSurface: fakeMeasureSurface,
      minTarget: 44,
      minText: 12,
      timeoutMs: 0,
    });
    assert.equal(measured.capsuleMeasurement.status, "failed");
    assert.match(measured.capsuleMeasurement.error, /surface: invalid measurement/);
    const failures = evaluate({
      engine: "sample-engine",
      profile: "phone-portrait",
      surfaces: [{ surface: "window", target: "marketplace", ...measured }],
    });
    assert.equal(failures.length, 1);
  }

  const malformedLayoutCases = [
    null,
    { sharedTheme: "yes", formFactor: "phone" },
    { sharedTheme: true, formFactor: 42 },
  ];
  for (const badLayout of malformedLayoutCases) {
    const page = {
      frames: () => [
        fakeFrame("http://127.0.0.1:1234/apps/marketplace/", {
          evaluateImpl: (_fn, _arg, count) => (count === 1 ? validSurface() : badLayout),
        }),
      ],
    };
    const measured = await measureCapsuleFrame(page, "marketplace", {
      measureSurface: fakeMeasureSurface,
      minTarget: 44,
      minText: 12,
      timeoutMs: 0,
    });
    assert.equal(measured.capsuleMeasurement.status, "failed");
    assert.match(measured.capsuleMeasurement.error, /layout: invalid layout measurement/);
    const failures = evaluate({
      engine: "sample-engine",
      profile: "phone-portrait",
      surfaces: [{ surface: "window", target: "marketplace", ...measured }],
    });
    assert.equal(failures.length, 1);
  }
});

test("delayed frame attachment succeeds within timeoutMs", async () => {
  let checks = 0;
  const page = {
    frames: () => {
      checks += 1;
      if (checks < 3) {
        return [fakeFrame("http://127.0.0.1:1234/apps/home-gui/")];
      }
      return [
        fakeFrame("http://127.0.0.1:1234/apps/home-gui/"),
        fakeFrame("http://127.0.0.1:1234/apps/marketplace/"),
      ];
    },
  };
  const measured = await measureCapsuleFrame(page, "marketplace", {
    measureSurface: fakeMeasureSurface,
    minTarget: 44,
    minText: 12,
    timeoutMs: 500,
    pollMs: 10,
  });
  assert.equal(measured.capsuleMeasurement.status, "ok");
  assert.ok(checks >= 3);
  const failures = evaluate({
    engine: "sample-engine",
    profile: "phone-portrait",
    surfaces: [{ surface: "window", target: "marketplace", ...measured }],
  });
  assert.deepEqual(failures, []);
});

test("valid measurements pass and preserve form factor, overflow, target, and tablet rules", () => {
  assert.deepEqual(
    evaluate(
      {
        engine: "sample-engine",
        profile: "phone-portrait",
        surfaces: [
          { surface: "desktop" },
          {
            surface: "window",
            target: "marketplace",
            capsule: validSurface(),
            capsuleLayout: validLayout({ sharedTheme: true, formFactor: "phone" }),
            capsuleMeasurement: { status: "ok", target: "marketplace" },
          },
          {
            surface: "window",
            target: "elacity-player",
            capsule: validSurface(),
            capsuleLayout: validLayout({ sharedTheme: false, formFactor: null }),
            capsuleMeasurement: { status: "ok", target: "elacity-player" },
          },
        ],
      },
      { expectedTargets: ["marketplace", "elacity-player"] },
    ),
    [],
  );

  const overflowFailures = evaluate({
    engine: "sample-engine",
    profile: "phone-portrait",
    surfaces: [{
      surface: "window",
      target: "marketplace",
      capsule: validSurface({ overflow: true }),
      capsuleLayout: validLayout(),
      capsuleMeasurement: { status: "ok", target: "marketplace" },
    }],
  });
  assert.equal(overflowFailures.length, 1);
  assert.match(overflowFailures[0], /capsule horizontal overflow/);

  const targetFailures = evaluate({
    engine: "sample-engine",
    profile: "phone-portrait",
    surfaces: [{
      surface: "window",
      target: "marketplace",
      capsule: validSurface({ smallTargets: [{ selector: "button", width: 32, height: 32 }] }),
      capsuleLayout: validLayout(),
      capsuleMeasurement: { status: "ok", target: "marketplace" },
    }],
  });
  assert.equal(targetFailures.length, 1);
  assert.match(targetFailures[0], /1 capsule targets < 44px \(baseline 0\)/);

  const formFactorFailures = evaluate({
    engine: "sample-engine",
    profile: "phone-portrait",
    surfaces: [{
      surface: "window",
      target: "marketplace",
      capsule: validSurface(),
      capsuleLayout: validLayout({ sharedTheme: true, formFactor: "desktop" }),
      capsuleMeasurement: { status: "ok", target: "marketplace" },
    }],
  });
  assert.equal(formFactorFailures.length, 1);
  assert.match(formFactorFailures[0], /capsule frame form factor desktop \(expected phone\)/);

  // Tablet keeps small targets ungated when measurement is valid and form factor matches.
  assert.deepEqual(
    evaluate({
      engine: "sample-engine",
      profile: "tablet",
      surfaces: [{
        surface: "window",
        target: "marketplace",
        capsule: validSurface({ smallTargets: [{ selector: "button", width: 32, height: 32 }] }),
        capsuleLayout: validLayout({ sharedTheme: true, formFactor: "tablet" }),
        capsuleMeasurement: { status: "ok", target: "marketplace" },
      }],
    }),
    [],
  );

  // Tablet still fails on wrong form factor or failed/missing measurement.
  assert.equal(
    evaluate({
      engine: "sample-engine",
      profile: "tablet",
      surfaces: [{
        surface: "window",
        target: "marketplace",
        capsule: validSurface(),
        capsuleLayout: validLayout({ sharedTheme: true, formFactor: "phone" }),
        capsuleMeasurement: { status: "ok", target: "marketplace" },
      }],
    }).length,
    1,
  );
  assert.equal(
    evaluate({
      engine: "sample-engine",
      profile: "tablet",
      surfaces: [{
        surface: "window",
        target: "marketplace",
        capsule: null,
        capsuleLayout: null,
        capsuleMeasurement: { status: "failed", target: "marketplace", error: "boom" },
      }],
    }).length,
    1,
  );
});
