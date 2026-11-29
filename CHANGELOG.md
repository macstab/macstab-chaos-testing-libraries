# Changelog

All notable changes to this project will be documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.1.0] — 2026-11-29

### Bug Fixes

- **io:** Open the rule file with O_CLOEXEC ([66ae577](https://github.com/macstab/macstab-chaos-testing-libraries/commit/66ae5775a601ba7550b4a7f1127c764954af1ab3))
- **net:** Match a dual-stack wildcard listener with tcp4 and tcp6 rules ([e686473](https://github.com/macstab/macstab-chaos-testing-libraries/commit/e6864739bd46233537188bdf7a9faab9546a83e2))
- **init:** Reset a forked child's FAIL_AFTER counters, as the wrappers do ([98aca77](https://github.com/macstab/macstab-chaos-testing-libraries/commit/98aca778aa7d1d400296d7c661d867dda34eef69))
- **time:** Reject a numeric clock id that does not fit clockid_t ([6796efc](https://github.com/macstab/macstab-chaos-testing-libraries/commit/6796efc3ec2837019aad8091e2bd17579062c9e1))
- **io:** Reject a selector that is neither the wildcard nor an absolute path ([8412995](https://github.com/macstab/macstab-chaos-testing-libraries/commit/841299513ba488e064d2b74b6906de3041300bd0))
- Reject a @size gate where no call reports a byte count ([cda5628](https://github.com/macstab/macstab-chaos-testing-libraries/commit/cda56288ff374c0fe000af20d0d2c5fb5a76f23b))
- Reject a '#' that no blank precedes instead of cutting a value short ([31582dc](https://github.com/macstab/macstab-chaos-testing-libraries/commit/31582dc13f91cd63755fbba81da8879c3a236320))
- **io,net:** Reject a @size gate on an operation with no byte count ([ba54ca1](https://github.com/macstab/macstab-chaos-testing-libraries/commit/ba54ca13a1c75985f941427b80655d2a01bcecdb))
- **io:** Guard fallocate's length and cover its size gate with a test ([b75f25f](https://github.com/macstab/macstab-chaos-testing-libraries/commit/b75f25f2b0c0b5fa15b220ddadd0ed1e4dea3323))
- **net:** Apply RESET only when this process is the socket's sole owner ([366154c](https://github.com/macstab/macstab-chaos-testing-libraries/commit/366154c0f67ed7b35b5e5fdffdc433471c52d7e9))
- **test:** Build the ownership test under GCC ([7602721](https://github.com/macstab/macstab-chaos-testing-libraries/commit/76027212b804a0af4af1d421ef5249124830812b))
- **init:** Bound a dropped pwrite's reported count, and reserve the slot state values ([9d1ef0b](https://github.com/macstab/macstab-chaos-testing-libraries/commit/9d1ef0ba30868452f5be33d841fd43393a245bf5))
- **init:** Chaos_init_core.h needs stdint.h for its own declaration ([bb626bb](https://github.com/macstab/macstab-chaos-testing-libraries/commit/bb626bb01056abb601ee92891c13f4dd2ee83320))
- A byte count above SSIZE_MAX is no byte count ([5976447](https://github.com/macstab/macstab-chaos-testing-libraries/commit/5976447ca0e0964ecf449894ba8d2d043355101c))
- **init:** The reload generation in every hits file, not only net's ([05dd4f5](https://github.com/macstab/macstab-chaos-testing-libraries/commit/05dd4f555bc2ceb872ea0f5598ec7c471a25987a))
- A child's draws follow its ordinal, not a constant every sibling shares ([189d9d3](https://github.com/macstab/macstab-chaos-testing-libraries/commit/189d9d3f6a13979f9fe0e8719841202389597d89))
- **init:** Never stop the application at a stop that has no tracer ([5f68902](https://github.com/macstab/macstab-chaos-testing-libraries/commit/5f6890290ecf435d17155b1d2b504662d27d8d6c))
- **init:** Take the rate's bytes before asking the rule, not after ([7696de7](https://github.com/macstab/macstab-chaos-testing-libraries/commit/7696de782aaed900429f42cb9b2fd6fcfaed8965))
- **test:** The MPTCP probe needs the seed source it does not compile ([2bc4bf7](https://github.com/macstab/macstab-chaos-testing-libraries/commit/2bc4bf7a3efd6023ba4bdbd7bd0cba266bcfb564))
- **init:** Time() answers with the seconds, which is where its value lives ([9b6a91a](https://github.com/macstab/macstab-chaos-testing-libraries/commit/9b6a91a30a1d1e38e4ed0a6c009348f2c943f7ac))
- **init:** A receive that reported more than it wrote corrupts nothing ([dbaa1ac](https://github.com/macstab/macstab-chaos-testing-libraries/commit/dbaa1ac695cde5c850f7e03d15482790956c13e0))
- **common:** The bucket keeps the millisecond it cannot turn into a token ([eda1266](https://github.com/macstab/macstab-chaos-testing-libraries/commit/eda1266b27b3ac9f8b71a6a3fefdb413901ba346))
- Five defects from the branch review, each with the test that finds it ([7d4af9c](https://github.com/macstab/macstab-chaos-testing-libraries/commit/7d4af9c02f707ebe87a5ea6ba8277a7d4b3b48a0))
- **init:** Draw the value once, and refuse an effect the filter cannot carry ([82acd4d](https://github.com/macstab/macstab-chaos-testing-libraries/commit/82acd4d62a1560807a3808a027d140d7e30cc39e))
- A rate table slot handed over starts empty, and is dropped at close ([37f437b](https://github.com/macstab/macstab-chaos-testing-libraries/commit/37f437b62cd247b4eb489a95aa26a6b20b099daf))
- **init:** A forked child is not suspended on the way in ([0476338](https://github.com/macstab/macstab-chaos-testing-libraries/commit/04763387a9347a203a9838e4a88ccd0edd33e6a2))
- A negative length is no byte count, and three stale doc claims ([403f0b9](https://github.com/macstab/macstab-chaos-testing-libraries/commit/403f0b927d96b35b8e4ac1e0fe39e3aff5787c9a))
- **init:** A dead thread's trace entries go with it, and chaos_init.c is measured ([35710ee](https://github.com/macstab/macstab-chaos-testing-libraries/commit/35710ee4867fe5235535e664cb53e0609623c70d))
- Five smaller defects from the branch review, and two tests that overclaimed ([2e4fdb0](https://github.com/macstab/macstab-chaos-testing-libraries/commit/2e4fdb05e0753518fdb00c354f31c8283a256041))
- **net:** A send that answers EAGAIN gives its bytes back ([d1d2940](https://github.com/macstab/macstab-chaos-testing-libraries/commit/d1d29409aee4df67ea613aa00c7cf7d15e593f01))
- The three points you and I agreed on, each measured before and after ([15f1ec3](https://github.com/macstab/macstab-chaos-testing-libraries/commit/15f1ec3205e7ffe417a5685cff0f0b79996fb269))
- The last four, and one of them was not what it looked like ([85989f8](https://github.com/macstab/macstab-chaos-testing-libraries/commit/85989f89c0f61a4019b696c1eee8fa6dfe068b29))
- **bench:** An unrecorded processor is not a matching one ([72b3089](https://github.com/macstab/macstab-chaos-testing-libraries/commit/72b3089dc3600894e9fb208c6358a5ad031952ea))

### Build

- Align arm64 shared objects to 64 KiB pages ([4970ed1](https://github.com/macstab/macstab-chaos-testing-libraries/commit/4970ed16c1c96c44b5085ff4f2aaeab301c10c4c))

### CI

- **bench:** A feature branch measures itself against its merge base ([98d0c33](https://github.com/macstab/macstab-chaos-testing-libraries/commit/98d0c33d368a01e7a8756e0ef03ebb65deb27817))
- **bench:** Dispatch a targeted A/B run, and document how to invoke either question ([a5f60d3](https://github.com/macstab/macstab-chaos-testing-libraries/commit/a5f60d312b3db4fee2f6138b34abccbe48bec847))
- **bench:** Measure against any ref, so "slower than the last release" can be answered ([9800036](https://github.com/macstab/macstab-chaos-testing-libraries/commit/9800036cae4f96dfb460da284a13f69c6e4a710b))
- **bench:** Keep the comparison report when the comparison fails ([636b567](https://github.com/macstab/macstab-chaos-testing-libraries/commit/636b567696bed1fb527464d0c512af499245b32a))

### Documentation

- Update CHANGELOG for 2.0.0 ([#52](https://github.com/macstab/macstab-chaos-testing-libraries/issues/52)) ([dd50851](https://github.com/macstab/macstab-chaos-testing-libraries/commit/dd5085145c4215a3055adc85d8aedbafbdfe93a1))
- **bench:** Add 2.0.0-benchmarks.md ([#53](https://github.com/macstab/macstab-chaos-testing-libraries/issues/53)) ([06b5a32](https://github.com/macstab/macstab-chaos-testing-libraries/commit/06b5a32ee18469307325284b8f4c59ae311b386c))
- Say what the byte count means for truncate and allocate ([bb57d96](https://github.com/macstab/macstab-chaos-testing-libraries/commit/bb57d965f97174612267eefead03ea0936ababf3))
- **seccomp:** Note where an allocate rule can miss posix_fallocate ([eaa3975](https://github.com/macstab/macstab-chaos-testing-libraries/commit/eaa3975a69e6053aa63da45c61acb45237b8cd6a))
- Write down what counts as an effect, and reject @until=0 ([af81e81](https://github.com/macstab/macstab-chaos-testing-libraries/commit/af81e81f0b4d7e0aea43341a0a6d6eb4e7d99fd9))
- The §7 design, with the two questions answered by experiment ([43ccb14](https://github.com/macstab/macstab-chaos-testing-libraries/commit/43ccb14f9e9299b0c7309399c8a85e46991e8dc1))
- Decide the trace set, and prove the mechanism in a default container ([f459988](https://github.com/macstab/macstab-chaos-testing-libraries/commit/f459988d0e9de169171140ab47b6b8ec7c4fdee2))
- How a rule file is delivered, and what asynchronous I/O is not ([a79dc46](https://github.com/macstab/macstab-chaos-testing-libraries/commit/a79dc46f10868a1384960746629f501b227902b5))
- A numeric errno is accepted in io and net, which the docs still denied ([a985683](https://github.com/macstab/macstab-chaos-testing-libraries/commit/a98568320c1e48403a371416b894cba84e1eac38))
- **net:** REDIRECT overwrites the caller's sockaddr under chaos-init ([75ff446](https://github.com/macstab/macstab-chaos-testing-libraries/commit/75ff446ca4fda2210ba20924a716dcb00352e9b6))
- How the 64 KiB alignment of the arm64 objects is verified ([5ddafbe](https://github.com/macstab/macstab-chaos-testing-libraries/commit/5ddafbe530ade1ce1a4b7b9e55531695f62fa1c6))
- What a notification, a trace stop and a blinded clock actually cost ([4b8cda8](https://github.com/macstab/macstab-chaos-testing-libraries/commit/4b8cda80130b2341e97a1959e031ca833638ea06))
- **net:** Close:RESET resets nothing against PostgreSQL, measured ([d80369d](https://github.com/macstab/macstab-chaos-testing-libraries/commit/d80369df79369696c9f320e3dbe4c2ab94e09938))
- What an existing rule file has to change for 2.1.0 (**BREAKING**) ([759700c](https://github.com/macstab/macstab-chaos-testing-libraries/commit/759700cafac8de672bf88f7e2ae54c7366faa9f2))
- **bench:** The gate's not-gated verdict says what it now means ([2f59eaa](https://github.com/macstab/macstab-chaos-testing-libraries/commit/2f59eaad96f38b38f15149ab6295c3c50bde225c))

### Features

- **io:** Report the length of truncate so @size can gate it ([8a9e310](https://github.com/macstab/macstab-chaos-testing-libraries/commit/8a9e31045083ec20cddb2e519a99b1665c8f0a14))
- **status:** Add the warn channel to the status file ([06a890a](https://github.com/macstab/macstab-chaos-testing-libraries/commit/06a890af636bd6e806334869b9102c88d86b0434))
- Warn about a rule an earlier one always wins against ([59af5bd](https://github.com/macstab/macstab-chaos-testing-libraries/commit/59af5bd2e658f749f8a97b13a2ac612bcf8e41bd))
- **io,net:** Accept a numeric errno, as the other libraries do ([3ffd650](https://github.com/macstab/macstab-chaos-testing-libraries/commit/3ffd650a0147483f60a596f5dfd2f73d90f1cf7d))
- **net:** Report suppressed RESETs in the hits file ([7b8600b](https://github.com/macstab/macstab-chaos-testing-libraries/commit/7b8600bdaed8c0bedc3d878d9638d29a46312582))
- **io,net:** Give LATENCY the optional probability the other libraries have ([43a4be1](https://github.com/macstab/macstab-chaos-testing-libraries/commit/43a4be175351af0884f0e58ee9f84661150b1140))
- **io:** Derive faults from the rule and the call, not from a thread stream ([29e2647](https://github.com/macstab/macstab-chaos-testing-libraries/commit/29e2647e71209676ace440ec323652638a9b23ab))
- **net:** Derive faults from the rule and the call, not from a thread stream ([989b7c6](https://github.com/macstab/macstab-chaos-testing-libraries/commit/989b7c6b57e43a38a0459e675e9b9168f64f5e20))
- **dns,time,memory,process:** Finish the counter-based draw model ([f229aa0](https://github.com/macstab/macstab-chaos-testing-libraries/commit/f229aa0c753379d50d75586c9fd9f564a3633aaf))
- Add the @every=N qualifier, gating every Nth evaluation ([33907e3](https://github.com/macstab/macstab-chaos-testing-libraries/commit/33907e3c5f41da685dbeb615e833bda17b7d0d8d))
- Name the rule-file generation in the hits file ([10e76ce](https://github.com/macstab/macstab-chaos-testing-libraries/commit/10e76ceb00b58314483554abce6eb0e1b5d51f49))
- **time:** Add FREEZE, a clock that stands still ([2035e17](https://github.com/macstab/macstab-chaos-testing-libraries/commit/2035e177c8ed5e9af712747ad46834446fef102b))
- **net:** Select an endpoint by address prefix ([cc9ec8c](https://github.com/macstab/macstab-chaos-testing-libraries/commit/cc9ec8c09a7ff7061cce13ca307b6f21fc43103f))
- **io:** Add DROP, a write that reports success and writes nothing ([916fd05](https://github.com/macstab/macstab-chaos-testing-libraries/commit/916fd0578ab93d83550e0e5d5d5e5cc6c1a15ddc))
- **net:** Add DROP, a datagram send that reports success and sends nothing ([81f1d08](https://github.com/macstab/macstab-chaos-testing-libraries/commit/81f1d088fc077ad7dad8782e38442779f08ab19d))
- **io:** Report a filesystem as full or nearly full ([5084ac5](https://github.com/macstab/macstab-chaos-testing-libraries/commit/5084ac529b5cc5a5dae01e9ad678a6707354a127))
- **init:** The filter can answer a set of system calls with TRACE ([415900d](https://github.com/macstab/macstab-chaos-testing-libraries/commit/415900d750ff56050452f91fa3e7c8caeb9ffae5))
- **init:** Register access for a tracee at a seccomp trace stop ([a7622ec](https://github.com/macstab/macstab-chaos-testing-libraries/commit/a7622ec4233c8489510fbce46f60b88112318f9b))
- **init:** TORN under chaos-init, through a ptrace stop ([0d3fe97](https://github.com/macstab/macstab-chaos-testing-libraries/commit/0d3fe97b53b154c0a690202762a008a231c4230f))
- **init:** TRICKLE under chaos-init, on a stream receive ([ee5f2a4](https://github.com/macstab/macstab-chaos-testing-libraries/commit/ee5f2a406473fcf1b1d140017908213c81b9256a))
- **init:** The stop after the call, and CORRUPT under chaos-init ([72a8e33](https://github.com/macstab/macstab-chaos-testing-libraries/commit/72a8e337e425aac62d57f9b1bdfe087c58539688))
- **init:** CORRUPT on a receive, at the stop after the call ([decf023](https://github.com/macstab/macstab-chaos-testing-libraries/commit/decf02367716f3a3970c8349425505fecea983b0))
- **init:** DUP under chaos-init, across both stops of a receive ([be3acba](https://github.com/macstab/macstab-chaos-testing-libraries/commit/be3acba0bf7475c7ca6b92664856bd0ade892d2e))
- **init:** Write DROP under chaos-init, through a call of its own ([8f1c9d9](https://github.com/macstab/macstab-chaos-testing-libraries/commit/8f1c9d9d4f50088f991f45e79b1a126d6ee88a3f))
- **init:** Close RESET under chaos-init, through a call that runs first ([7e86638](https://github.com/macstab/macstab-chaos-testing-libraries/commit/7e8663826333bd5a230568fef341e7645536701f))
- **init:** Time rules under chaos-init, by making the vDSO lookups fail ([e0c8426](https://github.com/macstab/macstab-chaos-testing-libraries/commit/e0c8426ba8a1172283f8574f9130f7b9e62f62b4))
- **init:** Say when a process cannot be read, and name the cure ([4a0e1af](https://github.com/macstab/macstab-chaos-testing-libraries/commit/4a0e1af47301fd86d67ff91b206cbce89f2f577f))
- **init:** Dns LATENCY under chaos-init, matched by the name in the query ([b5465d0](https://github.com/macstab/macstab-chaos-testing-libraries/commit/b5465d0215c76eed21166fa7082b3195a0d6f0cd))
- **policy:** @at=+N, a delay measured from the rule's own activation ([09e3370](https://github.com/macstab/macstab-chaos-testing-libraries/commit/09e3370ac39db3254bb445b904e6f4d3a95651b4))
- **effects:** THROTTLE, a byte rate on the write and the send side ([a19988b](https://github.com/macstab/macstab-chaos-testing-libraries/commit/a19988b1ef855f45f4072252bbfb2c036a86673c))
- **init:** Read a rule file when it is replaced, not when a call arrives ([cc22d02](https://github.com/macstab/macstab-chaos-testing-libraries/commit/cc22d02d8ce4c27f3891890d91dac674b7540acb))
- **net:** REDIRECT, a connect that lands somewhere else ([8aa71e1](https://github.com/macstab/macstab-chaos-testing-libraries/commit/8aa71e19e18bdcf983b83c311d4bb35afee88b80))

### Performance

- One rule-file check per clock read, and a relaxed evaluation counter ([9c2031b](https://github.com/macstab/macstab-chaos-testing-libraries/commit/9c2031b645bdb389a3802f01bd4202822e71a871))
- **net:** Ask for the socket type only when a rule throttles ([3e63d45](https://github.com/macstab/macstab-chaos-testing-libraries/commit/3e63d450f0422b314b16f1db65aa71e2107b0d91))

### Testing

- **io:** Let the harness apply the real policy gates ([bc9262a](https://github.com/macstab/macstab-chaos-testing-libraries/commit/bc9262ac5965c6cc2fac920d486efb88366a2dc0))
- **io:** Make the negative-length assertion discriminate ([46e90ad](https://github.com/macstab/macstab-chaos-testing-libraries/commit/46e90adda19b419cb855f927c544b166798415de))
- **init:** The data effects against a static Go binary, and what it hides ([25c8ff5](https://github.com/macstab/macstab-chaos-testing-libraries/commit/25c8ff5e87416f992cab6fc93279fe81cb25992e))
- A read-only root filesystem keeps the rule and loses the report ([ea883a8](https://github.com/macstab/macstab-chaos-testing-libraries/commit/ea883a87ef15057753174cecdc8a819d6e9bee75))
- **net:** The ownership scan is SOLE only where every process can be read ([f811dce](https://github.com/macstab/macstab-chaos-testing-libraries/commit/f811dce9f2527b866378e670852204fe43cf9d7f))
- **init:** Decide RESET in a fixed world, not in the one the host happens to have ([79d660d](https://github.com/macstab/macstab-chaos-testing-libraries/commit/79d660dfed0547fa82d384879e676827eb144017))
- Three assertions that could not fail, and one that crashed ([fca890b](https://github.com/macstab/macstab-chaos-testing-libraries/commit/fca890b08b8b5274604ade5577652b76a51905e2))

## [2.0.0] — 2026-10-25

### Bug Fixes

- **io:** Resolve libc symbols lazily so wrappers survive early constructors ([8be40ec](https://github.com/macstab/macstab-chaos-testing-libraries/commit/8be40ec1b6127f703077ff90e7ba7e6f8e7f4990))
- **io:** Resolve libc symbols lazily so wrappers survive early constructors ([7300ddd](https://github.com/macstab/macstab-chaos-testing-libraries/commit/7300ddd35c77899f5fc7e08a0df8a9842ddefe88))
- **io:** Resolve libc symbols lazily so wrappers survive early constructors ([#28](https://github.com/macstab/macstab-chaos-testing-libraries/issues/28)) ([fe6f523](https://github.com/macstab/macstab-chaos-testing-libraries/commit/fe6f5232a11dc1fecccfe76ff7e5158f237c15ee))
- MPTCP fallback connections under chaos-init; fewer net lookups on non-sockets ([#42](https://github.com/macstab/macstab-chaos-testing-libraries/issues/42)) ([4d4303d](https://github.com/macstab/macstab-chaos-testing-libraries/commit/4d4303d09e83526dca75ad33979dc92c9eda4c73))
- **bench:** Gate only between sweeps on the same CPU model; skip Markdown-only PRs ([94966b3](https://github.com/macstab/macstab-chaos-testing-libraries/commit/94966b3b9c1ef1e50ec3729be3f6a969f78095c1))

### Build

- **release:** Ship chaos-init-amd64 and chaos-init-arm64 ([032770b](https://github.com/macstab/macstab-chaos-testing-libraries/commit/032770bd6cf314b7ed2309bcec1db33a7f4bbef5))
- **changelog:** Make bare x.y.z tags the changelog version boundaries ([6efb3eb](https://github.com/macstab/macstab-chaos-testing-libraries/commit/6efb3eb7a8dbecd922d6edde677930fc37ce8214))

### CI

- A release pipeline with valid benchmarks, a pre-release gate and a runbook ([#41](https://github.com/macstab/macstab-chaos-testing-libraries/issues/41)) ([1952666](https://github.com/macstab/macstab-chaos-testing-libraries/commit/195266656ec41970e25de0b0dc1c76a8cd61ec81))

### Documentation

- Update CHANGELOG for 1.0.1 ([#25](https://github.com/macstab/macstab-chaos-testing-libraries/issues/25)) ([08cbb25](https://github.com/macstab/macstab-chaos-testing-libraries/commit/08cbb252c6e5c5f6b19fb49393fc016550875fa6))
- **bench:** Add 1.0.1-benchmarks.md ([#26](https://github.com/macstab/macstab-chaos-testing-libraries/issues/26)) ([f2fec58](https://github.com/macstab/macstab-chaos-testing-libraries/commit/f2fec5846fada4f85fcb2dc1df38cfe48424dcf5))
- **bench:** Add 1.0.1-benchmarks.md ([#29](https://github.com/macstab/macstab-chaos-testing-libraries/issues/29)) ([e52c280](https://github.com/macstab/macstab-chaos-testing-libraries/commit/e52c2805585aa98018af185a6bd0b12599aa47a6))
- **bench:** Add 1.0.1-benchmarks.md ([#31](https://github.com/macstab/macstab-chaos-testing-libraries/issues/31)) ([54043a2](https://github.com/macstab/macstab-chaos-testing-libraries/commit/54043a2c62f4117941d1724938661f3f0c0b7926))
- Update CHANGELOG for 2.0.0 ([#36](https://github.com/macstab/macstab-chaos-testing-libraries/issues/36)) ([488a464](https://github.com/macstab/macstab-chaos-testing-libraries/commit/488a464b4fd5b67751d23f28486b8de6f555f8af))
- **bench:** Add 2.0.0-benchmarks.md ([#37](https://github.com/macstab/macstab-chaos-testing-libraries/issues/37)) ([b180199](https://github.com/macstab/macstab-chaos-testing-libraries/commit/b1801991b29144f2ecd1cfeb91ef2f656204e3dc))
- Update CHANGELOG for 2.0.0 ([#45](https://github.com/macstab/macstab-chaos-testing-libraries/issues/45)) ([fd37c70](https://github.com/macstab/macstab-chaos-testing-libraries/commit/fd37c70984f5e5cd280c0a0160c89a16e3a8f4df))
- Update CHANGELOG for 2.0.0 ([#47](https://github.com/macstab/macstab-chaos-testing-libraries/issues/47)) ([11322e4](https://github.com/macstab/macstab-chaos-testing-libraries/commit/11322e49577247c15d0b49d6ec3a161ad91d68fd))
- **bench:** Add 2.0.0-benchmarks.md ([#48](https://github.com/macstab/macstab-chaos-testing-libraries/issues/48)) ([0d8a6e0](https://github.com/macstab/macstab-chaos-testing-libraries/commit/0d8a6e09e8fb618a1b9f04dc5672a2d86aca92e3))

### Features

- SECCOMP injection mode (chaos-init), review fixes, full coverage ([#33](https://github.com/macstab/macstab-chaos-testing-libraries/issues/33)) ([c3dde32](https://github.com/macstab/macstab-chaos-testing-libraries/commit/c3dde32e3e8012402e24287ccee7675901584ae5))

### Miscellaneous

- Sync main into develop after 1.0.1 ([#27](https://github.com/macstab/macstab-chaos-testing-libraries/issues/27)) ([2e6599a](https://github.com/macstab/macstab-chaos-testing-libraries/commit/2e6599a723178152cf95e6a2e86ff4ddea40a1b0))
- Sync main into develop after 1.0.1 ([#30](https://github.com/macstab/macstab-chaos-testing-libraries/issues/30)) ([ab2fc5b](https://github.com/macstab/macstab-chaos-testing-libraries/commit/ab2fc5bac78535a6b3ff436eba390454487ec275))
- Sync main into develop ([8327f2a](https://github.com/macstab/macstab-chaos-testing-libraries/commit/8327f2ad345de4a88d39ca5b6da924d920b43bbc))
- Sync main into develop after 2.0.0 ([#38](https://github.com/macstab/macstab-chaos-testing-libraries/issues/38)) ([2dfc449](https://github.com/macstab/macstab-chaos-testing-libraries/commit/2dfc449ad61035b643647578e1da7add8e0fb668))
- Sync main into develop after 2.0.0 ([#39](https://github.com/macstab/macstab-chaos-testing-libraries/issues/39)) ([616e28b](https://github.com/macstab/macstab-chaos-testing-libraries/commit/616e28bcc3776c9d8b325de8316514836c9a7a9b))
- Sync main into develop before 2.0.1 ([#43](https://github.com/macstab/macstab-chaos-testing-libraries/issues/43)) ([1f8b786](https://github.com/macstab/macstab-chaos-testing-libraries/commit/1f8b786dd25b77667ed3767cbf6a4f59fb22d92d))
- Record main as merged for the 2.0.1 release ([0288f90](https://github.com/macstab/macstab-chaos-testing-libraries/commit/0288f90342d9ec3f02962fac5335ae04a2d16261))

### Performance

- Fork children store only the per-process state that changed ([ae03bf4](https://github.com/macstab/macstab-chaos-testing-libraries/commit/ae03bf4569b2e65c44631e555e17881f747086d7))
- **net:** Resolve the second end of a connection only when it could win ([6ca5986](https://github.com/macstab/macstab-chaos-testing-libraries/commit/6ca59861171c8d6e055fa2fe34eb13c667c5082b))
- **io:** Resolve a new descriptor's path at its first rule check, not at open ([88f6407](https://github.com/macstab/macstab-chaos-testing-libraries/commit/88f6407bf116471f484ca2183c37cbe9b31969a8))

### Testing

- **io:** Cover concurrent symbol resolution; document the ordering contract ([d3c47d3](https://github.com/macstab/macstab-chaos-testing-libraries/commit/d3c47d338a3fd68a22b58ea8f9d3a2a354b35865))

## [1.0.1] — 2026-09-28

### Bug Fixes

- Improve changelog PR creation to handle post-release automation edge cases ([4b93329](https://github.com/macstab/macstab-chaos-testing-libraries/commit/4b93329c158b7c8fa0cce37e29b4e75cb802299e))
- **net:** Bound UNIX sun_path scan by address_length ([7140af3](https://github.com/macstab/macstab-chaos-testing-libraries/commit/7140af3e92af0937b8427c7c2f95a31913ed41d7))

### Documentation

- Update CHANGELOG for 1.0.0 ([#20](https://github.com/macstab/macstab-chaos-testing-libraries/issues/20)) ([ba054b4](https://github.com/macstab/macstab-chaos-testing-libraries/commit/ba054b4e5c857cb01093a504ba74add672b4de87))
- **bench:** Add 1.0.0-benchmarks.md ([#21](https://github.com/macstab/macstab-chaos-testing-libraries/issues/21)) ([41e0c2f](https://github.com/macstab/macstab-chaos-testing-libraries/commit/41e0c2f6ce9166f28f0d8b830ab3d9701bdc43f9))
- **demo:** Add runnable per-fault demo profiles ([4162de0](https://github.com/macstab/macstab-chaos-testing-libraries/commit/4162de0d0e7ba1cdc91635ef34b9c14ed479325f))

### Miscellaneous

- Sync main into develop after 1.0.0 ([46eec28](https://github.com/macstab/macstab-chaos-testing-libraries/commit/46eec28679528989cfdddb613cf7c9b646693d3e))
- Add Apache-2.0 LICENSE file ([9513472](https://github.com/macstab/macstab-chaos-testing-libraries/commit/9513472745a16dc8994567faa190c8e41575b0c0))
- Ignore Python bytecode caches ([597f7c7](https://github.com/macstab/macstab-chaos-testing-libraries/commit/597f7c7d388a8c31ee8b329542da2c7ab69880d7))

### Refactoring

- Remove unused `run_trio` function from benchmarking script ([8429118](https://github.com/macstab/macstab-chaos-testing-libraries/commit/8429118b32a57bfe6c8e167a1d91e726ec28a2f8))

## [1.0.0] — 2026-05-03

### Bug Fixes

- **ci:** Fixing the workflow ([#3](https://github.com/macstab/macstab-chaos-testing-libraries/issues/3)) ([4f38268](https://github.com/macstab/macstab-chaos-testing-libraries/commit/4f38268e9e8eedb2ff9ed47037e3bbc01a6363c6))
- Make release workable ([#7](https://github.com/macstab/macstab-chaos-testing-libraries/issues/7)) ([68429c4](https://github.com/macstab/macstab-chaos-testing-libraries/commit/68429c4d65a6a25bf7613f1222e0f73105f64120))
- Correct release ([#8](https://github.com/macstab/macstab-chaos-testing-libraries/issues/8)) ([6b0a232](https://github.com/macstab/macstab-chaos-testing-libraries/commit/6b0a232a341574a14f1aa05f2792bae5daa0bc22))
- Refactor release workflow to improve changelog automation and remove unused bot token checks. ([11646f1](https://github.com/macstab/macstab-chaos-testing-libraries/commit/11646f109d340d0848c4496bcd9988ed99c16e1e))
- Refactor release workflow to improve changelog automation and remove unused bot token checks. ([f58fedb](https://github.com/macstab/macstab-chaos-testing-libraries/commit/f58fedb55671383ffcef1880893552bdc875b736))
- Add release-over-release benchmarking and regression gating to release workflow ([9c72734](https://github.com/macstab/macstab-chaos-testing-libraries/commit/9c72734045f5803ab57a6e959a72a4aebe4af513))
- Scope chaos rules to target-specific patterns to avoid matching harness calls ([7d2f39d](https://github.com/macstab/macstab-chaos-testing-libraries/commit/7d2f39d416504da6f9e5dae6c2de0b4e15740e48))

### CI

- Use semver glob tag trigger without v prefix ([#5](https://github.com/macstab/macstab-chaos-testing-libraries/issues/5)) ([724dd81](https://github.com/macstab/macstab-chaos-testing-libraries/commit/724dd81dd1fa2fd77bc673242ee6a424da146ab9))
- Use semver glob tag trigger without v prefix ([#5](https://github.com/macstab/macstab-chaos-testing-libraries/issues/5)) ([#6](https://github.com/macstab/macstab-chaos-testing-libraries/issues/6)) ([9065d2a](https://github.com/macstab/macstab-chaos-testing-libraries/commit/9065d2ae260b8237ce66fc7dad9999b4300aa336))

### Documentation

- Update CHANGELOG for 1.0.0 ([#9](https://github.com/macstab/macstab-chaos-testing-libraries/issues/9)) ([450b48b](https://github.com/macstab/macstab-chaos-testing-libraries/commit/450b48b6e535a19e293293657e950e3204c2e200))
- Update CHANGELOG for 1.0.0 ([#10](https://github.com/macstab/macstab-chaos-testing-libraries/issues/10)) ([433dd9b](https://github.com/macstab/macstab-chaos-testing-libraries/commit/433dd9b665d87e52bf2215fabebff6aa054b7cb7))
- Update CHANGELOG for 1.0.0 ([#11](https://github.com/macstab/macstab-chaos-testing-libraries/issues/11)) ([ffc58a5](https://github.com/macstab/macstab-chaos-testing-libraries/commit/ffc58a519ceacf651bc143e9f517e4a6859d5ec7))
- Update CHANGELOG for 1.0.0 ([#12](https://github.com/macstab/macstab-chaos-testing-libraries/issues/12)) ([e5bcc75](https://github.com/macstab/macstab-chaos-testing-libraries/commit/e5bcc7502d476d9787bfe44818684a6b06afe31c))
- **bench:** Add 1.0.0-benchmarks.md ([#13](https://github.com/macstab/macstab-chaos-testing-libraries/issues/13)) ([a0278d0](https://github.com/macstab/macstab-chaos-testing-libraries/commit/a0278d0d1fb19d7e9fce70b8a13f737982f34f69))
- Update CHANGELOG for 1.0.0 ([#15](https://github.com/macstab/macstab-chaos-testing-libraries/issues/15)) ([5509824](https://github.com/macstab/macstab-chaos-testing-libraries/commit/5509824a452ee26c3acac71ece3eab4d40a41c38))
- **bench:** Add 1.0.0-benchmarks.md ([#16](https://github.com/macstab/macstab-chaos-testing-libraries/issues/16)) ([3be92ac](https://github.com/macstab/macstab-chaos-testing-libraries/commit/3be92ac243557c412791792db871b6955948870c))
- **bench:** Add 1.0.0-benchmarks.md ([#18](https://github.com/macstab/macstab-chaos-testing-libraries/issues/18)) ([f8e468e](https://github.com/macstab/macstab-chaos-testing-libraries/commit/f8e468e1af13c727c4c76baea092f52cc50c83ad))
- Update CHANGELOG for 1.0.0 ([#19](https://github.com/macstab/macstab-chaos-testing-libraries/issues/19)) ([b135ac5](https://github.com/macstab/macstab-chaos-testing-libraries/commit/b135ac5f18d0b5be6d38b1ca9fd4ae71dd558175))

### Features

- Initial release  ([ecf0e0e](https://github.com/macstab/macstab-chaos-testing-libraries/commit/ecf0e0ea16aae0ce8c94f1f0e04e05bd8484c402))
- Add benchmark matrix generation and upload to release workflow ([ee1b015](https://github.com/macstab/macstab-chaos-testing-libraries/commit/ee1b015ea4fd19a9c1f454d3426787586d569634))
- Add benchmarking matrix with multi-variant support to release workflow ([35a86dd](https://github.com/macstab/macstab-chaos-testing-libraries/commit/35a86dd50a4decc09111589d2817d77f165d0e90))
- Add benchmarking matrix with multi-variant support to release workflow ([9cf2e23](https://github.com/macstab/macstab-chaos-testing-libraries/commit/9cf2e234e9c0007620968725c99cd1e4e0bc62e3))
- Add benchmarking matrix with multi-variant support to release workflow ([3e875b6](https://github.com/macstab/macstab-chaos-testing-libraries/commit/3e875b667ecb2b730c3be90156847a6ad26eb12d))

### Miscellaneous

- Sync main into develop after 1.0.0 ([#14](https://github.com/macstab/macstab-chaos-testing-libraries/issues/14)) ([26b8831](https://github.com/macstab/macstab-chaos-testing-libraries/commit/26b8831d4cbc739aee9bec908603344137d3d7e8))


