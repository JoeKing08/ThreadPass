import { materializeSegmentObjects } from './dist/src/profile/local-offline/segments.js';
const objects = {
  'history/committed/main_x/seg_dev_a_000001.jsonl.extent_0': new Uint8Array([65,66]),
  'coordination/journal/committed/seg_dev_a_000001.jsonl.extent_0': new Uint8Array([67]),
};
materializeSegmentObjects(objects);
console.log('after materialize keys:', Object.keys(objects));
