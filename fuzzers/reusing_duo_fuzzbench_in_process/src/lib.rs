//! Two fuzzer instances on one trial (LibAFL Launcher + LLMP): one client per
//! core, a reusing client and a cmplog client by default. They share the
//! output queue directory (InMemoryOnDiskCorpus locks file names) and pass new
//! testcases to each other through the broker; each keeps its own in-memory
//! corpus and schedule. --duo-mode reusing2 / cmplog2 runs the same role on
//! both cores, the controls for "two cores" versus "two methods".
//!
//! Each role is its arm's fuzzer, copied: `fuzz_reusing` is the body of
//! `fuzz` in `reusing_fuzzbench_in_process` (the libafl_reusing arm) and
//! `fuzz_cmplog` that of `fuzz` in LibAFL bb579e62 `fuzzers/fuzzbench` with
//! libafl_cmplog's four patches (the libafl_cmplog arm). Only what a Launcher
//! client cannot do as a single process differs: the restarter and monitor
//! setup moves to `fuzz` here (the Launcher and its broker), and each client
//! posts its own dry-run file. Keep them diffable against their sources.
use mimalloc::MiMalloc;
#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

use core::{cell::RefCell, time::Duration};
#[cfg(unix)]
use std::os::unix::io::AsRawFd;
use std::{
    collections::HashMap,
    env,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::PathBuf,
    process,
};

use clap::{Arg, Command};
use libafl::{
    corpus::{Corpus, InMemoryOnDiskCorpus, OnDiskCorpus},
    events::{launcher::Launcher, EventConfig, LlmpRestartingEventManager},
    executors::{inprocess::InProcessExecutor, ExitKind},
    feedback_or,
    feedbacks::{CrashFeedback, MaxMapFeedback, TimeFeedback},
    fuzzer::{Fuzzer, StdFuzzer},
    inputs::{BytesInput, HasTargetBytes, Input},
    monitors::{SimpleMonitor, OnDiskTOMLMonitor},
    mutators::{
        scheduled::havoc_mutations, token_mutations::I2SRandReplace, tokens_mutations,
        StdMOptMutator, StdScheduledMutator, Tokens,
    },
    observers::{CanTrack, HitcountsMapObserver, TimeObserver},
    schedulers::{
        powersched::PowerSchedule, IndexesLenTimeMinimizerScheduler, StdWeightedScheduler,
    },
    stages::{
        calibrate::CalibrationStage, power::StdPowerMutationalStage, StdMutationalStage,
        TracingStage,
    },
    state::{HasCorpus, StdState},
    Error, HasMetadata,
};
use libafl_bolts::{
    core_affinity::{get_core_ids, CoreId, Cores},
    current_time,
    os::dup2,
    rands::StdRand,
    shmem::{ShMemProvider, StdShMemProvider},
    tuples::{tuple_list, Merge},
    AsSlice,
};
#[cfg(any(target_os = "linux", target_vendor = "apple"))]
use libafl_targets::autotokens;
use libafl_targets::{
    libfuzzer_initialize, libfuzzer_test_one_input, std_edges_map_observer, CmpLogObserver,
};
use reusing_core::{
    Ablation, FromSeed, OriginFeedback, ReusingEnergyStage, ReusingStage, StageLabel,
};

/// The power stage's ceiling on one draw, `HAVOC_MAX_MULT * 100` in
/// `libafl::schedulers::testcase_score`, which keeps it private. The energy
/// split caps finds at this times its mult, as AFL++ does.
const POWER_MAX_ITERATIONS: usize = 64 * 100;

/// The one state type both roles run: the arms' `StdState`, as the Launcher's
/// single client closure needs it.
type DuoState = StdState<BytesInput, InMemoryOnDiskCorpus<BytesInput>, StdRand, OnDiskCorpus<BytesInput>>;
type DuoMgr = LlmpRestartingEventManager<(), DuoState, StdShMemProvider>;

#[derive(Clone, Copy, Debug, PartialEq)]
enum DuoMode {
    /// First core reusing, every other core cmplog.
    Duo,
    Reusing2,
    Cmplog2,
}

/// The fuzzer main (as `no_mangle` C function)
#[no_mangle]
pub extern "C" fn libafl_main() {
    // Registry the metadata types used in this fuzzer
    // Needed only on no_std
    // unsafe { RegistryBuilder::register::<Tokens>(); }

    let res = match Command::new(env!("CARGO_PKG_NAME"))
        .version(env!("CARGO_PKG_VERSION"))
        .author("AFLplusplus team")
        .about("LibAFL-based fuzzer for Fuzzbench")
        .arg(
            Arg::new("out")
                .short('o')
                .long("output")
                .help("The directory to place finds in ('corpus')"),
        )
        .arg(
            Arg::new("in")
                .short('i')
                .long("input")
                .help("The directory to read initial inputs from ('seeds')"),
        )
        .arg(
            Arg::new("tokens")
                .short('x')
                .long("tokens")
                .help("A file to read tokens from, to be used during fuzzing"),
        )
        .arg(
            Arg::new("logfile")
                .short('l')
                .long("logfile")
                .help("Duplicates all output to this file")
                .default_value("libafl.log"),
        )
        .arg(
            Arg::new("timeout")
                .short('t')
                .long("timeout")
                .help("Timeout for each individual execution, in milliseconds")
                .default_value("1200"),
        )
        .arg(
            Arg::new("reusing-dir")
                .short('r')
                .long("reusing-dir")
                .required(true)
                .help(
                    "The taint scan's output for these seeds (value_pool.dict, \
                     unsolved_condition, the .dtaint files)",
                ),
        )
        .arg(
            Arg::new("reusing-ablation")
                .long("reusing-ablation")
                .value_parser(["random-pos", "random-val"])
                .help(
                    "Ablation for the reusing stage. 'random-pos' writes pool \
                     values at random offsets; 'random-val' writes random bytes \
                     at the tainted ranges",
                ),
        )
        .arg(
            Arg::new("cores")
                .short('c')
                .long("cores")
                .required(true)
                .help("Cores for the clients, e.g. 300,301; the first one is the reusing client"),
        )
        .arg(
            Arg::new("broker-port")
                .short('p')
                .long("broker-port")
                .help("The LLMP broker's TCP port, distinct per trial on one host")
                .default_value("1337"),
        )
        .arg(
            Arg::new("duo-mode")
                .long("duo-mode")
                .value_parser(["duo", "reusing2", "cmplog2"])
                .help("duo: reusing + cmplog; reusing2 / cmplog2: one role on every core")
                .default_value("duo"),
        )
        .arg(Arg::new("remaining"))
        .try_get_matches()
    {
        Ok(res) => res,
        Err(err) => {
            println!(
                "Syntax: {}, [-x dictionary] -o corpus_dir -i seed_dir\n{:?}",
                env::current_exe()
                    .unwrap_or_else(|_| "fuzzer".into())
                    .to_string_lossy(),
                err,
            );
            return;
        }
    };

    println!(
        "Workdir: {:?}",
        env::current_dir().unwrap().to_string_lossy().to_string()
    );

    if let Some(filenames) = res.get_many::<String>("remaining") {
        let filenames: Vec<&str> = filenames.map(String::as_str).collect();
        if !filenames.is_empty() {
            run_testcases(&filenames);
            return;
        }
    }

    // For fuzzbench, crashes and finds are inside the same `corpus` directory, in the "queue" and "crashes" subdir.
    let mut out_dir = PathBuf::from(
        res.get_one::<String>("out")
            .expect("The --output parameter is missing")
            .to_string(),
    );
    if fs::create_dir(&out_dir).is_err() {
        println!("Out dir at {:?} already exists.", &out_dir);
        if !out_dir.is_dir() {
            println!("Out dir at {:?} is not a valid directory!", &out_dir);
            return;
        }
    }

    let stats_file = out_dir.clone().join("stats.toml");

    let mut crashes = out_dir.clone();
    crashes.push("crashes");
    out_dir.push("queue");

    let in_dir = PathBuf::from(
        res.get_one::<String>("in")
            .expect("The --input parameter is missing")
            .to_string(),
    );
    if !in_dir.is_dir() {
        println!("In dir at {:?} is not a valid directory!", &in_dir);
        return;
    }

    let tokens = res.get_one::<String>("tokens").map(PathBuf::from);

    let logfile = PathBuf::from(res.get_one::<String>("logfile").unwrap().to_string());

    let timeout = Duration::from_millis(
        res.get_one::<String>("timeout")
            .unwrap()
            .to_string()
            .parse()
            .expect("Could not parse timeout in milliseconds"),
    );

    let reusing_dir = PathBuf::from(res.get_one::<String>("reusing-dir").unwrap());

    let ablation = match res.get_one::<String>("reusing-ablation").map(String::as_str) {
        Some("random-pos") => Ablation::RandomPositions,
        Some("random-val") => Ablation::RandomValues,
        _ => Ablation::None,
    };

    let cores = Cores::from_cmdline(res.get_one::<String>("cores").unwrap())
        .expect("Could not parse --cores");
    let broker_port: u16 = res
        .get_one::<String>("broker-port")
        .unwrap()
        .parse()
        .expect("Could not parse --broker-port");
    let mode = match res.get_one::<String>("duo-mode").unwrap().as_str() {
        "reusing2" => DuoMode::Reusing2,
        "cmplog2" => DuoMode::Cmplog2,
        _ => DuoMode::Duo,
    };

    fuzz(
        out_dir,
        crashes,
        &in_dir,
        tokens,
        &logfile,
        timeout,
        &stats_file,
        reusing_dir,
        ablation,
        cores,
        broker_port,
        mode,
    )
    .expect("An error occurred while fuzzing");
}

fn run_testcases(filenames: &[&str]) {
    // The actual target run starts here.
    // Call LLVMFUzzerInitialize() if present.
    let args: Vec<String> = env::args().collect();
    if libfuzzer_initialize(&args) == -1 {
        println!("Warning: LLVMFuzzerInitialize failed with -1");
    }

    println!(
        "You are not fuzzing, just executing {} testcases",
        filenames.len()
    );
    for fname in filenames {
        println!("Executing {fname}");

        let mut file = File::open(fname).expect("No file found");
        let mut buffer = vec![];
        file.read_to_end(&mut buffer).expect("Buffer overflow");

        libfuzzer_test_one_input(&buffer);
    }
}

/// The duo's own part: the monitor and the broker, and one client per core
/// running its role's fuzzer.
#[allow(clippy::too_many_arguments)]
fn fuzz(
    corpus_dir: PathBuf,
    objective_dir: PathBuf,
    seed_dir: &PathBuf,
    tokenfile: Option<PathBuf>,
    logfile: &PathBuf,
    timeout: Duration,
    stats_file: &PathBuf,
    reusing_dir: PathBuf,
    ablation: Ablation,
    cores: Cores,
    broker_port: u16,
    mode: DuoMode,
) -> Result<(), Error> {
    // The arms' monitor and output: each line to stdout and, timestamped, to
    // the logfile. It runs in the broker here, the process the Launcher starts
    // from, whose stdout is never sent to /dev/null; the Launcher clones its
    // monitor, so the closure holds the logfile's path, not an open handle.
    let monitor_log = logfile.clone();
    let monitor = OnDiskTOMLMonitor::new(
        stats_file,
        SimpleMonitor::with_user_monitor(
            move |s| {
                println!("{s}");
                if let Ok(mut log) = OpenOptions::new().append(true).create(true).open(&monitor_log) {
                    writeln!(log, "{:?} {s}", current_time()).unwrap();
                }
            }
        )
    );

    let shmem_provider = StdShMemProvider::new()?;

    // The Launcher matches its cores against POSITIONS in the process's
    // allowed CPU list (get_core_ids), not against core numbers, yet hands
    // run_client the real core it bound to. Under taskset or a docker cpuset
    // the two differ, and real numbers match nothing: no client starts. Take
    // real core numbers, give the Launcher their positions, and decide the
    // role on the real number it reports back.
    let allowed = get_core_ids()?;
    let mut positions = Vec::new();
    for want in &cores.ids {
        let pos = allowed.iter().position(|c| c == want).ok_or_else(|| {
            Error::illegal_argument(format!(
                "core {want:?} is not in this process's CPU set {allowed:?}"
            ))
        })?;
        positions.push(pos);
    }
    let first_core = cores.ids[0];
    let cores = Cores::from(positions);
    println!("Duo: cores {:?}, launcher positions {:?}, mode {mode:?}", first_core, cores.ids);

    let mut run_client = |state: Option<DuoState>, mgr: DuoMgr, core_id: CoreId| {
        let reusing_role = match mode {
            DuoMode::Duo => core_id == first_core,
            DuoMode::Reusing2 => true,
            DuoMode::Cmplog2 => false,
        };
        println!(
            "Duo: client on core {core_id:?}, role {}",
            if reusing_role { "reusing" } else { "cmplog" }
        );
        if reusing_role {
            fuzz_reusing(
                state,
                mgr,
                core_id,
                corpus_dir.clone(),
                objective_dir.clone(),
                seed_dir,
                tokenfile.clone(),
                logfile,
                timeout,
                reusing_dir.clone(),
                ablation,
            )
        } else {
            fuzz_cmplog(
                state,
                mgr,
                core_id,
                corpus_dir.clone(),
                objective_dir.clone(),
                seed_dir,
                tokenfile.clone(),
                logfile,
                timeout,
            )
        }
    };

    match Launcher::builder()
        .shmem_provider(shmem_provider)
        // One configuration name for both roles: same binary and same main
        // observers, so a receiver can trust the sender's map without rerunning.
        .configuration(EventConfig::from_name("duo"))
        .monitor(monitor)
        .run_client(&mut run_client)
        .cores(&cores)
        .broker_port(broker_port)
        .build()
        .launch()
    {
        Ok(()) | Err(Error::ShuttingDown) => Ok(()),
        Err(err) => Err(err),
    }
}

/// The reusing client: `fuzz` of `reusing_fuzzbench_in_process`, from after
/// its restarter setup on.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
fn fuzz_reusing(
    state: Option<DuoState>,
    mut mgr: DuoMgr,
    core_id: CoreId,
    corpus_dir: PathBuf,
    objective_dir: PathBuf,
    seed_dir: &PathBuf,
    tokenfile: Option<PathBuf>,
    logfile: &PathBuf,
    timeout: Duration,
    reusing_dir: PathBuf,
    ablation: Ablation,
) -> Result<(), Error> {
    let log = RefCell::new(OpenOptions::new().append(true).create(true).open(logfile)?);

    // The reusing stage reports through `log`; stderr goes to /dev/null once
    // fuzzing starts, so it writes to the logfile instead.
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("reusing_core=info"))
        .target(env_logger::Target::Pipe(Box::new(
            OpenOptions::new().append(true).create(true).open(logfile)?,
        )))
        .init();

    #[cfg(unix)]
    let file_null = File::open("/dev/null")?;

    // Create an observation channel using the coverage map
    // We don't use the hitcounts (see the Cargo.toml, we use pcguard_edges)
    let edges_observer =
        HitcountsMapObserver::new(unsafe { std_edges_map_observer("edges") }).track_indices();

    // Create an observation channel to keep track of the execution time
    let time_observer = TimeObserver::new("time");

    let map_feedback = MaxMapFeedback::new(&edges_observer);

    let calibration = CalibrationStage::new(&map_feedback);

    // Feedback to rate the interestingness of an input
    // This one is composed by three Feedbacks in OR
    let mut feedback = feedback_or!(
        // New maximization map feedback linked to the edges observer and the feedback state
        map_feedback,
        // Time feedback, this one does not need a feedback state
        TimeFeedback::new(&time_observer),
        // OriginFeedback never decides anything; it records where each new
        // entry came from (reusing_core::origin) into the entry's .metadata.
        OriginFeedback::new()
    );

    // A feedback to choose if an input is a solution or not
    let mut objective = CrashFeedback::new();

    // If not restarting, create a State from scratch
    let mut state = state.unwrap_or_else(|| {
        StdState::new(
            // RNG
            StdRand::new(),
            // Corpus that will be evolved, we keep it in memory for performance
            InMemoryOnDiskCorpus::new(&corpus_dir).unwrap(),
            // Corpus in which we store solutions (crashes in this example),
            // on disk so the user can get them after stopping the fuzzer
            OnDiskCorpus::new(objective_dir).unwrap(),
            // States of the feedbacks.
            // The feedbacks can report the data that should persist in the State.
            &mut feedback,
            // Same for objective feedbacks
            &mut objective,
        )
        .unwrap()
    });

    println!("Let's fuzz :)");

    // The actual target run starts here.
    // Call LLVMFUzzerInitialize() if present.
    let args: Vec<String> = env::args().collect();
    if libfuzzer_initialize(&args) == -1 {
        println!("Warning: LLVMFuzzerInitialize failed with -1");
    }

    // Setup a MOPT mutator
    let mutator = StdMOptMutator::new(
        &mut state,
        havoc_mutations().merge(tokens_mutations()),
        7,
        5,
    )?;

    let power = StdPowerMutationalStage::new(mutator);

    // A minimization+queue policy to get testcasess from the corpus
    let scheduler = IndexesLenTimeMinimizerScheduler::new(
        &edges_observer,
        StdWeightedScheduler::with_schedule(&mut state, &edges_observer, Some(PowerSchedule::FAST)),
    );

    // A fuzzer with feedbacks and a corpus scheduler
    let mut fuzzer = StdFuzzer::new(scheduler, feedback, objective);

    // The wrapped harness function, calling out to the LLVM-style harness
    let mut harness = |input: &BytesInput| {
        let target = input.target_bytes();
        let buf = target.as_slice();
        libfuzzer_test_one_input(buf);
        ExitKind::Ok
    };

    // Create the executor for an in-process function with one observer for edge coverage and one for the execution time
    let mut executor = InProcessExecutor::with_timeout(
        &mut harness,
        tuple_list!(edges_observer, time_observer),
        &mut fuzzer,
        &mut state,
        &mut mgr,
        timeout,
    )?;

    // Loud failure on a missing scan dir: an arm quietly running without its
    // pool is indistinguishable from the baseline afterwards.
    let reusing = ReusingStage::new(reusing_dir, seed_names(seed_dir)?)
        .expect("Failed to load the taint scan's output")
        .with_ablation(ablation);

    // The one line that proves afterwards what this campaign loaded and which
    // arm it really was. Every restart prints it again.
    let pool_stats = reusing.pool().stats();
    println!(
        "Reusing pool loaded: {} entries ({} segments, {} patterns), {} unsolved sites, {} malformed lines, ablation={:?}",
        pool_stats.entries,
        pool_stats.segments,
        pool_stats.patterns,
        pool_stats.unsolved_sites,
        pool_stats.malformed,
        reusing.ablation()
    );

    let power = ReusingEnergyStage::new(power).with_max_base(POWER_MAX_ITERATIONS);

    // The order of the stages matter!
    // No cmplog: no tracing or i2s stage. (The duo binary carries trace-cmp,
    // CmpLogRtn and sancov_cmplog for its cmplog client; with no CmpLog
    // observer here their hooks return at once.) Everything else is libafl_stats.
    // StageLabel names what each stage finds in its Origin. No OriginMutator
    // on power: it assumes StdScheduledMutator's draws and would change MOpt's,
    // so a havoc find's Origin has no mutation names.
    let mut stages = tuple_list!(
        calibration,
        StageLabel::new("reusing", reusing),
        StageLabel::new("havoc", power)
    );

    // Read tokens
    if state.metadata_map().get::<Tokens>().is_none() {
        let mut toks = Tokens::default();
        if let Some(tokenfile) = tokenfile {
            toks.add_from_file(tokenfile)?;
        }
        #[cfg(any(target_os = "linux", target_vendor = "apple"))]
        {
            toks += autotokens()?;
        }

        if !toks.is_empty() {
            state.add_metadata(toks);
        }
    }

    // In case the corpus is empty (on first run), reset
    if state.must_load_initial_inputs() {
        state
            .load_initial_inputs_forced(&mut fuzzer, &mut executor, &mut mgr, &[seed_dir.clone()])
            .unwrap_or_else(|_| {
                println!("Failed to load initial corpus at {:?}", &seed_dir);
                process::exit(0);
            });
        println!("We imported {} inputs from disk.", state.corpus().count());

        // Everything in the corpus right now came in with the seeds: the
        // energy split pays finds over seeds, and this mark is how it tells
        // them apart. Only here, on the first start: a restarted process gets
        // the corpus back from the serialized state, marks and finds
        // included, and must not mark the finds.
        let seed_ids: Vec<_> = state.corpus().ids().collect();
        for id in seed_ids {
            state
                .corpus()
                .get(id)?
                .borrow_mut()
                .add_metadata(FromSeed);
        }
    }

    let signal_dir = corpus_dir.join("signal");
    std::fs::create_dir_all(&signal_dir).unwrap();
    std::fs::File::create(signal_dir.join(format!("dryrun_finish_core{}", core_id.0))).unwrap();

    // Remove target output (logs still survive)
    #[cfg(unix)]
    {
        let null_fd = file_null.as_raw_fd();
        dup2(null_fd, io::stdout().as_raw_fd())?;
        if std::env::var("LIBAFL_FUZZBENCH_DEBUG").is_err() {
            dup2(null_fd, io::stderr().as_raw_fd())?;
        }
    }
    // reopen file to make sure we're at the end
    log.replace(OpenOptions::new().append(true).create(true).open(logfile)?);

    fuzzer.fuzz_loop(&mut stages, &mut executor, &mut state, &mut mgr)?;

    // Never reached
    Ok(())
}

/// The cmplog client: `fuzz` of LibAFL bb579e62 `fuzzers/fuzzbench` with
/// libafl_cmplog's patches, from after its restarter setup on.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
fn fuzz_cmplog(
    state: Option<DuoState>,
    mut mgr: DuoMgr,
    core_id: CoreId,
    corpus_dir: PathBuf,
    objective_dir: PathBuf,
    seed_dir: &PathBuf,
    tokenfile: Option<PathBuf>,
    logfile: &PathBuf,
    timeout: Duration,
) -> Result<(), Error> {
    let log = RefCell::new(OpenOptions::new().append(true).create(true).open(logfile)?);

    #[cfg(unix)]
    let file_null = File::open("/dev/null")?;

    // Create an observation channel using the coverage map
    // We don't use the hitcounts (see the Cargo.toml, we use pcguard_edges)
    let edges_observer =
        HitcountsMapObserver::new(unsafe { std_edges_map_observer("edges") }).track_indices();

    // Create an observation channel to keep track of the execution time
    let time_observer = TimeObserver::new("time");

    let cmplog_observer = CmpLogObserver::new("cmplog", true);

    let map_feedback = MaxMapFeedback::new(&edges_observer);

    let calibration = CalibrationStage::new(&map_feedback);

    // Feedback to rate the interestingness of an input
    // This one is composed by two Feedbacks in OR
    let mut feedback = feedback_or!(
        // New maximization map feedback linked to the edges observer and the feedback state
        map_feedback,
        // Time feedback, this one does not need a feedback state
        TimeFeedback::new(&time_observer)
    );

    // A feedback to choose if an input is a solution or not
    let mut objective = CrashFeedback::new();

    // If not restarting, create a State from scratch
    let mut state = state.unwrap_or_else(|| {
        StdState::new(
            // RNG
            StdRand::new(),
            // Corpus that will be evolved, we keep it in memory for performance
            InMemoryOnDiskCorpus::new(&corpus_dir).unwrap(),
            // Corpus in which we store solutions (crashes in this example),
            // on disk so the user can get them after stopping the fuzzer
            OnDiskCorpus::new(objective_dir).unwrap(),
            // States of the feedbacks.
            // The feedbacks can report the data that should persist in the State.
            &mut feedback,
            // Same for objective feedbacks
            &mut objective,
        )
        .unwrap()
    });

    println!("Let's fuzz :)");

    // The actual target run starts here.
    // Call LLVMFUzzerInitialize() if present.
    let args: Vec<String> = env::args().collect();
    if libfuzzer_initialize(&args) == -1 {
        println!("Warning: LLVMFuzzerInitialize failed with -1");
    }

    // Setup a randomic Input2State stage
    let i2s = StdMutationalStage::new(StdScheduledMutator::new(tuple_list!(I2SRandReplace::new())));

    // Setup a MOPT mutator
    let mutator = StdMOptMutator::new(
        &mut state,
        havoc_mutations().merge(tokens_mutations()),
        7,
        5,
    )?;

    let power = StdPowerMutationalStage::new(mutator);

    // A minimization+queue policy to get testcasess from the corpus
    let scheduler = IndexesLenTimeMinimizerScheduler::new(
        &edges_observer,
        StdWeightedScheduler::with_schedule(&mut state, &edges_observer, Some(PowerSchedule::FAST)),
    );

    // A fuzzer with feedbacks and a corpus scheduler
    let mut fuzzer = StdFuzzer::new(scheduler, feedback, objective);

    // The wrapped harness function, calling out to the LLVM-style harness
    let mut harness = |input: &BytesInput| {
        let target = input.target_bytes();
        let buf = target.as_slice();
        libfuzzer_test_one_input(buf);
        ExitKind::Ok
    };

    let mut tracing_harness = harness;

    // Create the executor for an in-process function with one observer for edge coverage and one for the execution time
    let mut executor = InProcessExecutor::with_timeout(
        &mut harness,
        tuple_list!(edges_observer, time_observer),
        &mut fuzzer,
        &mut state,
        &mut mgr,
        timeout,
    )?;

    // Setup a tracing stage in which we log comparisons
    let tracing = TracingStage::new(
        InProcessExecutor::with_timeout(
            &mut tracing_harness,
            tuple_list!(cmplog_observer),
            &mut fuzzer,
            &mut state,
            &mut mgr,
            timeout * 10,
        )?,
        // Give it more time!
    );

    // The order of the stages matter!
    let mut stages = tuple_list!(calibration, tracing, i2s, power);

    // Read tokens
    if state.metadata_map().get::<Tokens>().is_none() {
        let mut toks = Tokens::default();
        if let Some(tokenfile) = tokenfile {
            toks.add_from_file(tokenfile)?;
        }
        #[cfg(any(target_os = "linux", target_vendor = "apple"))]
        {
            toks += autotokens()?;
        }

        if !toks.is_empty() {
            state.add_metadata(toks);
        }
    }

    // In case the corpus is empty (on first run), reset
    if state.must_load_initial_inputs() {
        state
            .load_initial_inputs_forced(&mut fuzzer, &mut executor, &mut mgr, &[seed_dir.clone()])
            .unwrap_or_else(|_| {
                println!("Failed to load initial corpus at {:?}", &seed_dir);
                process::exit(0);
            });
        println!("We imported {} inputs from disk.", state.corpus().count());
    }

    let signal_dir = corpus_dir.join("signal");
    std::fs::create_dir_all(&signal_dir).unwrap();
    std::fs::File::create(signal_dir.join(format!("dryrun_finish_core{}", core_id.0))).unwrap();

    // Remove target output (logs still survive)
    #[cfg(unix)]
    {
        let null_fd = file_null.as_raw_fd();
        dup2(null_fd, io::stdout().as_raw_fd())?;
        if std::env::var("LIBAFL_FUZZBENCH_DEBUG").is_err() {
            dup2(null_fd, io::stderr().as_raw_fd())?;
        }
    }
    // reopen file to make sure we're at the end
    log.replace(OpenOptions::new().append(true).create(true).open(logfile)?);

    fuzzer.fuzz_loop(&mut stages, &mut executor, &mut state, &mut mgr)?;

    // Never reached
    Ok(())
}

/// Each seed's testcase name back to its filename.
///
/// The corpus names its entries by `Input::generate_name`, a hash of the
/// bytes, and forgets the seed's own filename -- which is the key the scan
/// wrote each .dtaint under. Hash every seed file the same way up front so the
/// stage can translate back. A duplicate seed (same bytes, two names) keeps
/// the first name; identical bytes got an identical .dtaint anyway.
fn seed_names(seed_dir: &PathBuf) -> Result<HashMap<String, String>, Error> {
    let mut names = HashMap::new();

    for entry in fs::read_dir(seed_dir)? {
        let path = entry?.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };

        let hash = BytesInput::new(bytes).generate_name(None);
        // Duo: every client saves the seeds into the one shared queue, and
        // InMemoryOnDiskCorpus names a taken file name's next copy
        // `<name>-2`, `<name>-3`, ... -- whichever client saves a seed later
        // holds it under a suffixed name. Map those too, or the reusing client
        // finds no .dtaint for every seed the other client saved first.
        for ctr in 2..=DUO_MAX_NAME_SUFFIX {
            names
                .entry(format!("{hash}-{ctr}"))
                .or_insert_with(|| name.to_string());
        }

        names
            .entry(hash)
            .or_insert_with(|| name.to_string());
    }

    Ok(names)
}

/// The highest `-<ctr>` suffix `seed_names` maps: one copy of a seed per
/// client, with room for seeds that share their bytes.
const DUO_MAX_NAME_SUFFIX: usize = 8;
