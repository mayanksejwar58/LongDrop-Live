// Moving average speed over the last few seconds, and the time remaining.
export function createMeter(total, now = () => performance.now(), windowMs = 3000) {
  const samples = [{ time: now(), done: 0 }];
  return {
    update(done) {
      const time = now();
      samples.push({ time, done });
      while (samples.length > 2 && time - samples[0].time > windowMs) samples.shift();
      const seconds = (time - samples[0].time) / 1000;
      const speed = seconds > 0 ? (done - samples[0].done) / seconds : 0;
      return { done, total, speed, eta: speed > 0 ? (total - done) / speed : Infinity };
    },
  };
}
