import assert from "node:assert/strict";
import test from "node:test";
import {ScriptFollower, BrowserSpeech, DeepgramSpeech, VisualDirector, normalizedWords} from "../manimext/studio/speech.mjs";
import {Timeline} from "../manimext/studio/timeline.mjs";
import {startFrames} from "../manimext/studio/pacing.mjs";
import {NarrationRecorder} from "../manimext/studio/recording.mjs";

const cues = [{key:"one", start:0, duration:10, narration:"Same bytes. A new alphabet."},
  {key:"two", start:10, duration:10, narration:"XOR is reversible. C sharp and Lean four agree."}];

test("interim revisions do not advance from repeated or unrelated text", () => {
  const follower = new ScriptFollower(cues);
  assert.equal(follower.match("same", "0"), 1);
  assert.equal(follower.match("same bytes", "0"), 2);
  assert.equal(follower.match("same bytes", "0"), 2);
  assert.equal(follower.match("same bytes", "0", true), 2);
  assert.equal(follower.match("a new alphabet", "1", true), 5);
  assert.equal(follower.match("utterly unrelated balloon", "2"), 5);
  assert.equal(follower.match("exclusive or is reversible", "2", true), 8);
});
test("technical speech aliases match without another model", () => {
  assert.deepEqual(normalizedWords("C# and Lean4 use XOR and Base64."),
    normalizedWords("C sharp and Lean four use exclusive or and base sixty four."));
});
test("manual fallback advances by sentence", () => {
  const follower = new ScriptFollower(cues);
  assert.equal(follower.advance(), 2);
  assert.equal(follower.advance(), 5);
  assert.equal(follower.position().cue.key, "two");
});
test("audio storage grows and trims without losing captured samples", () => {
  const timeline = new Timeline(.1, 10);
  timeline.write(new Float32Array([.25]), 0, [{audioStart:0, mediaStart:0}]);
  timeline.ensureCapacity(31);
  assert.equal(timeline.duration, 60);
  timeline.resize(.5);
  assert.equal(timeline.samples[0], .25);
  assert.equal(timeline.samples.length, 5);
  assert.equal(timeline.count, 1);
});
test("visual holds and transitions use audio timestamps", () => {
  let time = 0;
  const film = {currentTime:0, pause(){}, play(){return Promise.resolve();}};
  const director = new VisualDirector(film, ()=>time, [
    {key:"a", word:0, source_start:1, source_end:2},
    {key:"b", word:5, source_start:10, source_end:11},
  ]);
  director.update(0);
  time = 1; film.currentTime = 2; director.update(2);
  time = 4; director.update(5);
  time = 5; film.currentTime = 11; director.update(6);
  time = 8;
  const segments = director.finish();
  assert.deepEqual(segments.map(s=>[s.start,s.end]), [[0,1],[1,4],[4,5],[5,8]]);
  assert.equal(segments[1].source_start, segments[1].source_end);
});
test("film pause, seek, buffering and end cannot close a natural microphone span", () => {
  const film = new EventTarget();
  Object.assign(film, {currentTime:12, paused:false, ended:false, pause(){}});
  let stops = 0;
  const recorder = new NarrationRecorder(film, {stop(){stops++;}, enabled:true}, ()=>{});
  recorder.active = true; recorder.natural = true; recorder.context = {currentTime:3};
  recorder.span = {audioStart:1, mediaStart:0}; recorder.node = {port:{postMessage(){}}};
  for (const type of ["pause","waiting","seeking","ended"]) film.dispatchEvent(new Event(type));
  assert.ok(recorder.span);
  assert.equal(stops, 0);
  assert.equal(recorder.currentTime, 2);
  recorder.pause();
  assert.equal(recorder.position, 2);
  assert.equal(stops, 1);
});

test("multiword aliases keep script word ownership and spoken bits accept digits", () => {
  const follower = new ScriptFollower([{key:"one", narration:"C sharp and Lean four use exclusive or. The bits are zero one zero."}]);
  assert.equal(follower.match("C# and Lean4 use XOR", "1", true), 8);
  assert.equal(follower.match("the bits are 010", "2", true), 14);
});
test("pausing a moving reveal resumes it without a new trigger", () => {
  let time=0;
  const film={currentTime:0, pause(){}, play(){return Promise.resolve();}};
  const director=new VisualDirector(film,()=>time,[{key:"a",word:0,source_start:0,source_end:4}]);
  director.update(0); time=1; film.currentTime=1; director.pause();
  director.resume(); time=2; film.currentTime=2;
  const segments=director.finish();
  assert.equal(segments[1].source_end,2);
  director.reset(); assert.equal(director.suspended,null);
});
test("late events from an old Deepgram socket cannot stop a resumed connection", async () => {
  const sockets=[], results=[];
  globalThis.WebSocket=class {
    static OPEN=1;
    constructor(){this.readyState=1;this.bufferedAmount=0;sockets.push(this);}
    send(){}
    close(){}
  };
  const tracker=new DeepgramSpeech((...args)=>results.push(args),()=>{},async()=>({access_token:"fake-ephemeral"}));
  await tracker.start(); sockets[0].onopen();
  sockets[0].onmessage({data:JSON.stringify({type:"Results",is_final:true,channel:{alternatives:[{transcript:"same bytes"}]}})});
  tracker.stop(); await tracker.start(); sockets[1].onopen(); sockets[0].onclose();
  assert.equal(tracker.wanted,true);
  sockets[1].onmessage({data:JSON.stringify({type:"Results",is_final:true,channel:{alternatives:[{transcript:"a new alphabet"}]}})});
  assert.notEqual(results[0][1],results[1][1]);
  tracker.stop(); delete globalThis.WebSocket;
});

function speechFixture(options = {}) {
  const instances = [], messages = [], states = [], tasks = new Map();
  let now = 0, serial = 0;
  globalThis.SpeechRecognition = class {
    constructor() {instances.push(this);}
    start() {this.onstart?.();}
    abort() {this.aborted = true; this.onend?.();}
  };
  const timers = {
    setTimeout(fn,delay){const id=++serial;tasks.set(id,{fn,at:now+delay});return id;},
    clearTimeout(id){tasks.delete(id);},
    setInterval(){return -1;},
    clearInterval(){}
  };
  const browser = new BrowserSpeech(options.onWords || (()=>{}), text=>messages.push(text), ()=>now/1000,
    {timers, now:()=>now, hasVoice:()=>true, onState:s=>states.push(s),
      onBoundary:options.onBoundary || (()=>{})});
  const advance = delta => {
    now+=delta; const due=[...tasks].filter(([,task])=>task.at<=now);
    for(const [id,task] of due){tasks.delete(id);task.fn();}
  };
  const emit = (recognition,text,final=false) => recognition.onresult({
    resultIndex:0,results:[Object.assign([{transcript:text}],{isFinal:final})]});
  return {browser,instances,messages,states,advance,emit,close(){browser.stop();delete globalThis.SpeechRecognition;}};
}
test("temporary browser network failures reconnect while the capture owner is untouched",()=>{
  const fixture=speechFixture();
  try {
    fixture.browser.start(); const first=fixture.instances[0];
    first.onerror({error:"network"});
    assert.equal(fixture.browser.wanted,true);
    assert.equal(fixture.browser.state,"recovering");
    fixture.advance(500);
    assert.equal(fixture.instances.length,2);
    assert.equal(fixture.browser.state,"listening");
    first.onend(); assert.equal(fixture.browser.state,"listening");
  } finally {fixture.close();}
});
test("silently stalled recognition is restarted after voiced microphone input",()=>{
  const fixture=speechFixture();
  try {
    fixture.browser.start(); fixture.advance(13000); fixture.browser.checkHealth();
    assert.equal(fixture.browser.state,"recovering");
    assert.match(fixture.browser.reason,/no results/);
    fixture.advance(500); assert.equal(fixture.instances.length,2);
  } finally {fixture.close();}
});
test("permissions failures stop retrying and leave a clear manual recovery state",()=>{
  const fixture=speechFixture();
  try {
    fixture.browser.start(); fixture.instances[0].onerror({error:"not-allowed"});
    assert.equal(fixture.browser.wanted,false);
    assert.equal(fixture.browser.state,"blocked");
    fixture.advance(10000); assert.equal(fixture.instances.length,1);
    assert.match(fixture.messages[0],/Recording continues/);
  } finally {fixture.close();}
});
test("continuous interim speech can cross several full challenge 1.2 chapters", async()=>{
  // Read the plan through its dependency-free Python loader to use the real script.
  const {execFileSync}=await import("node:child_process");
  const {existsSync}=await import("node:fs");
  const python=existsSync(".venv/Scripts/python.exe")?".venv/Scripts/python.exe":".venv/bin/python";
  const cues=JSON.parse(execFileSync(python,["-c",
    "import json;from manimext.plan import load_plan;print(json.dumps(load_plan('1.2').timeline()))"],{encoding:"utf8"}));
  const words=cues.flatMap(cue=>cue.narration.trim().split(/\s+/));
  const follower=new ScriptFollower(cues);
  for(const count of [30,60,90,120,150,180,220,260,350,500])
    assert.equal(follower.match(words.slice(0,count).join(" "),"long-interim"),count);
  assert.equal(follower.match(words.slice(0,500).join(" "),"long-interim",true),500);
});
test("a reconnect commits unfinished speech and ignores repeated final results",()=>{
  const follower=new ScriptFollower(cues), delivered=[];
  const fixture=speechFixture({onWords:(text,id,final)=>{
    delivered.push(text);follower.match(text,id,final);
  },onBoundary:()=>follower.commit()});
  try {
    fixture.browser.start();fixture.emit(fixture.instances[0],"same bytes a new");
    assert.equal(follower.read,4);
    fixture.instances[0].onend();fixture.advance(250);
    fixture.emit(fixture.instances[1],"alphabet",true);
    assert.equal(follower.read,5);
    fixture.emit(fixture.instances[1],"alphabet",true);
    assert.equal(delivered.length,2);
    assert.equal(fixture.browser.snapshot().sessions,2);
  } finally {fixture.close();}
});
test("a failed preview frame does not stop later UI or camera frames",()=>{
  const queue=[], errors=[];let updates=0,renders=0;
  startFrames(()=>{updates++;if(updates===1)throw Error("transient layout failure");},
    ()=>{renders++;},error=>errors.push(error.message),callback=>queue.push(callback));
  queue.shift()(0);queue.shift()(50);
  assert.equal(updates,2);assert.equal(renders,2);assert.equal(queue.length,1);
  assert.deepEqual(errors,["transient layout failure"]);
});
