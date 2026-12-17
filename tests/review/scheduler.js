scheduler.timeout("tick", function () {
    if (TICK.evidenceId === "") return { runId: TICK.runId, status: "empty" };

    const step = scheduler.exec({
        command: "reprobe-review-fixture",
        args: [TICK.runId, TICK.evidenceId],
        sandboxPolicy: "sticky",
    });
    if (!step.success) throw new Error("review transport failure");

    const { httpStatus, body: result } = JSON.parse(step.output);
    if (httpStatus !== 200) {
        const integrityRejected = httpStatus === 400 &&
            result?.code === "failed_precondition" && result.message === "FIXTURE_INTEGRITY";
        return {
            runId: TICK.runId,
            status: "rejected",
            reason: integrityRejected ? "FIXTURE_INTEGRITY" : "GATEWAY_HTTP_ERROR",
        };
    }
    if (result.runId !== TICK.runId || result.evidenceId !== TICK.evidenceId || result.synthetic !== true) {
        throw new Error("review result correlation or provenance mismatch");
    }

    const review = {
        runId: result.runId,
        evidenceId: result.evidenceId,
        evidenceRunId: result.evidenceRunId,
        verdict: result.verdict,
        reasonCode: result.reasonCode,
        evidenceRefs: result.evidenceRefs,
        ruleIds: result.ruleIds,
        knowledgeVersion: result.knowledgeVersion,
        synthetic: result.synthetic,
    };
    const advisory = scheduler.llm("Give advisory text only for this synthetic review.\n" + JSON.stringify(review));
    return { runId: TICK.runId, status: "reviewed", review, advisory: advisory.text };
}, 1000);
