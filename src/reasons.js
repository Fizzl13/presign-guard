// One reason per code and subject, and the worst one: a second one that weighs less adds nothing, one that weighs more
// takes the place of the first (a stake account's staker handed over is orange, its withdrawer right after it red).
const WEIGHT = { info: 0, orange: 1, red: 2 };

export function pushReason(reasons, reason) {
  const at = reasons.findIndex((r) => r.code === reason.code && r.subject === reason.subject);
  if (at === -1) reasons.push(reason);
  else if (WEIGHT[reason.severity] > WEIGHT[reasons[at].severity]) reasons[at] = reason;
}
