// Strict app-frame measurement helpers shared by the phone layout smoke and
// its regression tests. Keeps missing, detached, malformed, and failed
// measurements distinct and guarantees none can silently pass.

function formatError(error) {
  if (error instanceof Error && error.message) {
    return error.message;
  }
  return String(error);
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function frameUrls(page) {
  const frames = typeof page?.frames === "function" ? page.frames() : [];
  return frames.map((candidate) => {
    try {
      return typeof candidate?.url === "function" ? candidate.url() : "<unavailable>";
    } catch (_error) {
      return "<unavailable>";
    }
  });
}

export function isValidCapsuleSurfaceMetrics(value) {
  return Boolean(
    value
      && typeof value === "object"
      && typeof value.overflow === "boolean"
      && Array.isArray(value.smallTargets)
      && Array.isArray(value.smallText)
      && typeof value.targetCount === "number"
      && Number.isFinite(value.targetCount),
  );
}

export function isValidCapsuleLayoutMetrics(value) {
  return Boolean(
    value
      && typeof value === "object"
      && typeof value.sharedTheme === "boolean"
      && (value.formFactor === null || typeof value.formFactor === "string"),
  );
}

export function findCapsuleFrame(page, target) {
  const frames = typeof page?.frames === "function" ? page.frames() : [];
  const marker = `/apps/${target}/`;
  return frames.find((candidate) => {
    try {
      if (typeof candidate?.isDetached === "function" && candidate.isDetached()) {
        return false;
      }
      return typeof candidate?.url === "function" && candidate.url().includes(marker);
    } catch (_error) {
      return false;
    }
  }) || null;
}

export async function measureCapsuleFrame(
  page,
  target,
  { measureSurface, minTarget, minText, timeoutMs = 5000, pollMs = 50 } = {},
) {
  const startedAt = Date.now();
  let capsuleFrame = findCapsuleFrame(page, target);
  while (!capsuleFrame && timeoutMs > 0 && Date.now() - startedAt < timeoutMs) {
    await sleep(Math.min(pollMs, Math.max(0, timeoutMs - (Date.now() - startedAt))));
    capsuleFrame = findCapsuleFrame(page, target);
  }
  if (!capsuleFrame) {
    return {
      capsule: null,
      capsuleLayout: null,
      capsuleMeasurement: {
        status: "missing",
        target,
        error: `app frame /apps/${target}/ not found`,
        observedFrames: frameUrls(page),
      },
    };
  }

  const errors = [];
  if (typeof capsuleFrame.waitForLoadState === "function") {
    const remainingMs = Math.max(timeoutMs - (Date.now() - startedAt), 500);
    try {
      await capsuleFrame.waitForLoadState("domcontentloaded", { timeout: remainingMs });
    } catch (error) {
      errors.push(`load: ${formatError(error)}`);
    }
  }

  let capsule = null;
  try {
    capsule = await capsuleFrame.evaluate(measureSurface, { minTarget, minText });
    if (!isValidCapsuleSurfaceMetrics(capsule)) {
      errors.push(`surface: invalid measurement ${JSON.stringify(capsule)}`);
      capsule = null;
    }
  } catch (error) {
    errors.push(`surface: ${formatError(error)}`);
  }

  let capsuleLayout = null;
  try {
    capsuleLayout = await capsuleFrame.evaluate(() => ({
      sharedTheme: Boolean(document.querySelector('script[src*="elastos-theme.js"]')),
      formFactor: document.documentElement.getAttribute("data-el-form-factor"),
    }));
    if (!isValidCapsuleLayoutMetrics(capsuleLayout)) {
      errors.push(`layout: invalid layout measurement ${JSON.stringify(capsuleLayout)}`);
      capsuleLayout = null;
    }
  } catch (error) {
    errors.push(`layout: ${formatError(error)}`);
  }

  if (
    errors.length > 0
    || !isValidCapsuleSurfaceMetrics(capsule)
    || !isValidCapsuleLayoutMetrics(capsuleLayout)
  ) {
    return {
      capsule: isValidCapsuleSurfaceMetrics(capsule) ? capsule : null,
      capsuleLayout: isValidCapsuleLayoutMetrics(capsuleLayout) ? capsuleLayout : null,
      capsuleMeasurement: {
        status: "failed",
        target,
        error: errors.join("; ") || "app-frame measurement did not return valid metrics",
      },
    };
  }

  return {
    capsule,
    capsuleLayout,
    capsuleMeasurement: { status: "ok", target },
  };
}

export function evaluateCapsuleFrameFailures(
  run,
  { expectedTargets = null, expectedFormFactors, targetBaselines, minTargetPx },
) {
  const failures = [];
  const seenTargets = new Set();

  for (const surface of run.surfaces || []) {
    const isAppSurface = Boolean(surface.target) || surface.surface === "window" || surface.surface === "assistant-face";
    if (!isAppSurface) {
      continue;
    }
    const label = `${run.engine}/${run.profile}/${surface.surface}:${surface.target || "missing-target"}`;
    if (typeof surface.target === "string" && surface.target) {
      seenTargets.add(surface.target);
    } else {
      failures.push(`${label}: missing app target for app-frame measurement`);
      continue;
    }

    const measurement = surface.capsuleMeasurement;
    if (measurement?.status === "missing") {
      failures.push(`${label}: missing app-frame measurement (${measurement.error || "frame not found"})`);
      continue;
    }
    if (measurement?.status === "failed") {
      failures.push(`${label}: failed app-frame measurement (${measurement.error || "evaluation failed"})`);
      continue;
    }
    if (measurement && measurement.status !== "ok") {
      failures.push(`${label}: unsuccessful app-frame measurement (status=${String(measurement.status)})`);
      continue;
    }

    const surfaceValid = isValidCapsuleSurfaceMetrics(surface.capsule);
    const layoutValid = isValidCapsuleLayoutMetrics(surface.capsuleLayout);
    if (!surfaceValid) {
      failures.push(`${label}: missing app-frame surface measurement`);
    }
    if (!layoutValid) {
      failures.push(`${label}: missing app-frame layout measurement`);
    }
    if (!surfaceValid || !layoutValid) {
      continue;
    }

    const expectedFormFactor = expectedFormFactors?.[run.profile];
    if (surface.capsuleLayout.sharedTheme && expectedFormFactor && surface.capsuleLayout.formFactor !== expectedFormFactor) {
      failures.push(`${label}: capsule frame form factor ${surface.capsuleLayout.formFactor} (expected ${expectedFormFactor})`);
    }
    const capsuleLimit = targetBaselines?.[run.profile]?.[surface.target];
    if (capsuleLimit !== undefined && surface.capsule.overflow) {
      failures.push(`${label}: capsule horizontal overflow`);
    }
    if (capsuleLimit !== undefined && surface.capsule.smallTargets.length > capsuleLimit) {
      failures.push(`${label}: ${surface.capsule.smallTargets.length} capsule targets < ${minTargetPx}px (baseline ${capsuleLimit})`);
    }
  }

  if (Array.isArray(expectedTargets)) {
    for (const target of expectedTargets) {
      if (!seenTargets.has(target)) {
        failures.push(`${run.engine}/${run.profile}/app:${target}: missing app-frame measurement (surface not recorded)`);
      }
    }
  }

  return failures;
}
