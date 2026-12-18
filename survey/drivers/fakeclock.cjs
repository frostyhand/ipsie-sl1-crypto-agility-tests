// Shifts Date.now and performance.now by an offset the survey can advance.
let offset = 0;
const realNow = Date.now.bind(Date);
Date.now = () => realNow() + offset;
const realPerf = performance.now.bind(performance);
performance.now = () => realPerf() + offset;
module.exports = { advance: (ms) => { offset += ms; } };
