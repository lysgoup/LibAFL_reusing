//! Two fuzzer instances on one trial (LibAFL Launcher + LLMP): one client per
//! core, a reusing client and a cmplog client by default. They share the
//! output queue directory (InMemoryOnDiskCorpus locks file names) and pass new
//! testcases to each other through the broker; each keeps its own in-memory
//! corpus and schedule. --duo-mode reusing2 / cmplog2 runs the same role on
//! both cores, the controls for "two cores" versus "two methods".
use mimalloc::MiMalloc;
#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

use core::time::Duration;
#[cfg(unix)]
use std::os::unix::io::AsRawFd;
use std::{
    collections::HashMap,
    env,
    fs::{self, File, OpenOptions},
    io::{self, Read},
    path::PathBuf,
    process,
};

use clap::{Arg, Command};
use libafl::{
    corpus::{Corpus, InMemoryOnDiskCorpus, OnDiskCorpus},
    events::{launcher::Launcher, EventConfig},
    executors::{inprocess::InProcessExecutor, ExitKind},
    feedback_or,
    feedbacks::{CrashFeedback, MaxMapFeedback, TimeFeedback},
    fuzzer::{Fuzzer, StdFuzzer},
    inputs::{BytesInput, HasTargetBytes, Input},
    monitors::{MultiMonitor, OnDiskTOMLMonitor},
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
    os::dup2,
    rands::StdRand,
    shmem::{ShMemProvider, StdShMemProvider},
    tuples::{tuple_list, Merge},
    AsSlice,
};
use libafl_targets::{
    libfuzzer_initialize, libfuzzer_test_one_input, std_edges_map_observer, CmpLogObserver,
};
use reusing_core::{
    Ablation, FromSeed, OriginFeedback, ReusingEnergyStage, ReusingStage, StageLabel,
};

/// The power stage's ceiling on one draw, `HAVOC_MAX_MULT * 100` in
/// `libafl::schedulers::testcase_score`, which keeps it private.
const POWER_MAX_ITERATIONS: usize = 64 * 100;

#[derive(Clone, Copy, Debug, PartialEq)]
enum DuoMode {
    /// First core reusing, every other core cmplog.
    Duo,
    Reusing2,
    Cmplog2,
}

#[no_mangle]
pub extern "C" fn libafl_main() {
    let res = match Command::new(env!("CARGO_PKG_NAME"))
        .about("LibAFL duo: reusing + cmplog clients on one corpus")
        .arg(Arg::new("out").short('o').long("output"))
        .arg(Arg::new("in").short('i').long("input"))
        .arg(Arg::new("tokens").short('x').long("tokens"))
        .arg(Arg::new("logfile").short('l').long("logfile").default_value("libafl.log"))
        .arg(Arg::new("timeout").short('t').long("timeout").default_value("1200"))
        .arg(Arg::new("reusing-dir").short('r').long("reusing-dir").required(true))
        .arg(
            Arg::new("reusing-ablation")
                .long("reusing-ablation")
                .value_parser(["random-pos", "random-val"]),
        )
        .arg(
            Arg::new("cores")
                .short('c')
                .long("cores")
                .required(true)
                .help("Cores for the clients, e.g. 300,301; the first one is the reusing client"),
        )
        .arg(Arg::new("broker-port").short('p').long("broker-port").default_value("1337"))
        .arg(
            Arg::new("duo-mode")
                .long("duo-mode")
                .value_parser(["duo", "reusing2", "cmplog2"])
                .default_value("duo"),
        )
        .arg(Arg::new("remaining"))
        .try_get_matches()
    {
        Ok(res) => res,
        Err(err) => {
            println!("{err}");
            return;
        }
    };

    if let Some(filenames) = res.get_many::<String>("remaining") {
        let filenames: Vec<&str> = filenames.map(String::as_str).collect();
        if !filenames.is_empty() {
            run_testcases(&filenames);
            return;
        }
    }

    let mut out_dir = PathBuf::from(res.get_one::<String>("out").expect("--output is missing"));
    if fs::create_dir(&out_dir).is_err() && !out_dir.is_dir() {
        println!("Out dir at {out_dir:?} is not a valid directory!");
        return;
    }
    let stats_file = out_dir.join("stats.toml");
    let crashes = out_dir.join("crashes");
    out_dir.push("queue");

    let in_dir = PathBuf::from(res.get_one::<String>("in").expect("--input is missing"));
    let tokens = res.get_one::<String>("tokens").map(PathBuf::from);
    let logfile = PathBuf::from(res.get_one::<String>("logfile").unwrap());
    let timeout = Duration::from_millis(
        res.get_one::<String>("timeout").unwrap().parse().expect("bad --timeout"),
    );
    let reusing_dir = PathBuf::from(res.get_one::<String>("reusing-dir").unwrap());
    let ablation = match res.get_one::<String>("reusing-ablation").map(String::as_str) {
        Some("random-pos") => Ablation::RandomPositions,
        Some("random-val") => Ablation::RandomValues,
        _ => Ablation::None,
    };
    let cores = Cores::from_cmdline(res.get_one::<String>("cores").unwrap()).expect("bad --cores");
    let broker_port: u16 = res.get_one::<String>("broker-port").unwrap().parse().expect("bad --broker-port");
    let mode = match res.get_one::<String>("duo-mode").unwrap().as_str() {
        "reusing2" => DuoMode::Reusing2,
        "cmplog2" => DuoMode::Cmplog2,
        _ => DuoMode::Duo,
    };

    fuzz(
        out_dir, crashes, in_dir, tokens, logfile, timeout, stats_file, reusing_dir, ablation,
        cores, broker_port, mode,
    )
    .expect("An error occurred while fuzzing");
}

fn run_testcases(filenames: &[&str]) {
    let args: Vec<String> = env::args().collect();
    if libfuzzer_initialize(&args) == -1 {
        println!("Warning: LLVMFuzzerInitialize failed with -1");
    }
    for fname in filenames {
        let mut buffer = vec![];
        File::open(fname).expect("No file found").read_to_end(&mut buffer).unwrap();
        libfuzzer_test_one_input(&buffer);
    }
}

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
fn fuzz(
    corpus_dir: PathBuf,
    objective_dir: PathBuf,
    seed_dir: PathBuf,
    tokenfile: Option<PathBuf>,
    logfile: PathBuf,
    timeout: Duration,
    stats_file: PathBuf,
    reusing_dir: PathBuf,
    ablation: Ablation,
    cores: Cores,
    broker_port: u16,
    mode: DuoMode,
) -> Result<(), Error> {
    // The reusing stage and this file report through the logfile; the
    // clients send their own stdout to /dev/null once fuzzing starts.
    env_logger::Builder::from_env(
        env_logger::Env::default().default_filter_or("reusing_core=info,libafl_duo=info"),
    )
    .target(env_logger::Target::Pipe(Box::new(
        OpenOptions::new().append(true).create(true).open(&logfile)?,
    )))
    .init();

    // The monitor runs in the broker (the launching process), whose stdout
    // stays open: per-client and global stats.
    let monitor = OnDiskTOMLMonitor::new(&stats_file, MultiMonitor::new(|s| println!("{s}")));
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
            Error::illegal_argument(format!("core {want:?} is not in this process's CPU set {allowed:?}"))
        })?;
        positions.push(pos);
    }
    let first_core = cores.ids[0];
    let cores = Cores::from(positions);
    log::info!(target: "libafl_duo", "cores {:?} -> launcher positions {:?}", first_core, cores.ids);

    let mut run_client = |state: Option<_>, mut mgr, core_id: CoreId| -> Result<(), Error> {
        let reusing_role = match mode {
            DuoMode::Duo => core_id == first_core,
            DuoMode::Reusing2 => true,
            DuoMode::Cmplog2 => false,
        };
        log::info!(
            target: "libafl_duo",
            "client on core {core_id:?}: role {}",
            if reusing_role { "reusing" } else { "cmplog" }
        );

        let edges_observer =
            HitcountsMapObserver::new(unsafe { std_edges_map_observer("edges") }).track_indices();
        let time_observer = TimeObserver::new("time");
        let map_feedback = MaxMapFeedback::new(&edges_observer);
        let calibration = CalibrationStage::new(&map_feedback);
        let mut feedback = feedback_or!(
            map_feedback,
            TimeFeedback::new(&time_observer),
            OriginFeedback::new()
        );
        let mut objective = CrashFeedback::new();

        let mut state = state.unwrap_or_else(|| {
            StdState::new(
                StdRand::new(),
                // Both clients write here; InMemoryOnDiskCorpus::new locks
                // each file name (.<name>.lafl_lock), so they never collide.
                InMemoryOnDiskCorpus::new(&corpus_dir).unwrap(),
                OnDiskCorpus::new(&objective_dir).unwrap(),
                &mut feedback,
                &mut objective,
            )
            .unwrap()
        });

        let args: Vec<String> = env::args().collect();
        if libfuzzer_initialize(&args) == -1 {
            println!("Warning: LLVMFuzzerInitialize failed with -1");
        }

        let mutator = StdMOptMutator::new(
            &mut state,
            havoc_mutations().merge(tokens_mutations()),
            7,
            5,
        )?;
        let power = StdPowerMutationalStage::new(mutator);

        let scheduler = IndexesLenTimeMinimizerScheduler::new(
            &edges_observer,
            StdWeightedScheduler::with_schedule(&mut state, &edges_observer, Some(PowerSchedule::FAST)),
        );
        let mut fuzzer = StdFuzzer::new(scheduler, feedback, objective);

        let mut harness = |input: &BytesInput| {
            let target = input.target_bytes();
            libfuzzer_test_one_input(target.as_slice());
            ExitKind::Ok
        };
        let mut tracing_harness = harness;

        let mut executor = InProcessExecutor::with_timeout(
            &mut harness,
            tuple_list!(edges_observer, time_observer),
            &mut fuzzer,
            &mut state,
            &mut mgr,
            timeout,
        )?;

        if state.metadata_map().get::<Tokens>().is_none() {
            let mut toks = Tokens::default();
            if let Some(tokenfile) = &tokenfile {
                toks.add_from_file(tokenfile)?;
            }
            if !toks.is_empty() {
                state.add_metadata(toks);
            }
        }

        if state.must_load_initial_inputs() {
            state
                .load_initial_inputs_forced(&mut fuzzer, &mut executor, &mut mgr, &[seed_dir.clone()])
                .unwrap_or_else(|_| {
                    println!("Failed to load initial corpus at {:?}", &seed_dir);
                    process::exit(0);
                });
            log::info!(
                target: "libafl_duo",
                "core {core_id:?}: imported {} inputs",
                state.corpus().count()
            );
            // Seeds only, on the first start (as in reusing_fuzzbench_in_process).
            let seed_ids: Vec<_> = state.corpus().ids().collect();
            for id in seed_ids {
                state.corpus().get(id)?.borrow_mut().add_metadata(FromSeed);
            }
        }

        let signal_dir = corpus_dir.join("signal");
        fs::create_dir_all(&signal_dir).unwrap();
        File::create(signal_dir.join(format!("dryrun_finish_core{}", core_id.0))).unwrap();

        #[cfg(unix)]
        {
            let null = File::open("/dev/null")?;
            dup2(null.as_raw_fd(), io::stdout().as_raw_fd())?;
            if env::var("LIBAFL_FUZZBENCH_DEBUG").is_err() {
                dup2(null.as_raw_fd(), io::stderr().as_raw_fd())?;
            }
        }

        if reusing_role {
            let reusing = ReusingStage::new(reusing_dir.clone(), seed_names(&seed_dir)?)
                .expect("Failed to load the taint scan's output")
                .with_ablation(ablation);
            let p = reusing.pool().stats();
            log::info!(
                target: "libafl_duo",
                "core {core_id:?}: reusing pool {} entries, {} patterns, {} unsolved sites",
                p.entries,
                p.patterns,
                p.unsolved_sites
            );
            let power = ReusingEnergyStage::new(power).with_max_base(POWER_MAX_ITERATIONS);
            let mut stages = tuple_list!(
                calibration,
                StageLabel::new("reusing", reusing),
                StageLabel::new("havoc", power)
            );
            fuzzer.fuzz_loop(&mut stages, &mut executor, &mut state, &mut mgr)?;
        } else {
            // libafl_stats's cmplog: a tracing run with the CmpLog map, then
            // input-to-state replacement.
            let cmplog_observer = CmpLogObserver::new("cmplog", true);
            let tracing = TracingStage::new(InProcessExecutor::with_timeout(
                &mut tracing_harness,
                tuple_list!(cmplog_observer),
                &mut fuzzer,
                &mut state,
                &mut mgr,
                timeout * 10,
            )?);
            let i2s =
                StdMutationalStage::new(StdScheduledMutator::new(tuple_list!(I2SRandReplace::new())));
            let mut stages = tuple_list!(
                calibration,
                tracing,
                StageLabel::new("i2s", i2s),
                StageLabel::new("havoc", power)
            );
            fuzzer.fuzz_loop(&mut stages, &mut executor, &mut state, &mut mgr)?;
        }
        Ok(())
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

/// Each seed's testcase name back to its filename (the .dtaint key).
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
        names
            .entry(BytesInput::new(bytes).generate_name(None))
            .or_insert_with(|| name.to_string());
    }
    Ok(names)
}
