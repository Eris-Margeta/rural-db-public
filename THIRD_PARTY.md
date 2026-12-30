# Third-party materials and notices

The [MIT notice](docs/notices/template-MIT.txt) covers inherited repository template material.
Rural itself uses the [Apache License 2.0](LICENSE).

Rural has no external Zig packages. See [the package manifest](build.zig.zon). The Zig compiler, its standard
library and your C library are tools of the build and keep their own licences.

Two test files contain published test vectors:

| File | Material | Source |
|---|---|---|
| [tests/grove_next/chunk.zig](tests/grove_next/chunk.zig) | Lengths and expected digests of the official BLAKE3 test vectors | [BLAKE3-team/BLAKE3](https://github.com/BLAKE3-team/BLAKE3), offered under CC0 1.0 or Apache 2.0 |
| [tests/prototype/pq_provider.zig](tests/prototype/pq_provider.zig) | Public ACVP vectors for ML-KEM and ML-DSA | [usnistgov/ACVP-Server](https://github.com/usnistgov/ACVP-Server), published by NIST |

The model checker TLC is not included. [tools/formal/toolchain.json](tools/formal/toolchain.json)
names the release and its digest.

The [Code of Conduct](CODE_OF_CONDUCT.md) is adapted from the
[Contributor Covenant 2.1](https://www.contributor-covenant.org/version/2/1/code_of_conduct.html),
licensed under the Creative Commons Attribution 4.0 International licence
([CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)). It is shortened and reworded here.

## NIST notice for the ACVP vectors

The source of the ML-KEM and ML-DSA vectors is the National Institute of Standards
and Technology (NIST). `tests/prototype/pq_provider.zig` holds a selection of them,
written as Zig constants. This is the notice of the
[ACVP-Server README](https://github.com/usnistgov/ACVP-Server#license), complete:

> NIST-developed software is provided by NIST as a public service. You may use, copy, and distribute copies of the software in any medium, provided that you keep intact this entire notice. You may improve, modify, and create derivative works of the software or any portion of the software, and you may copy and distribute such modifications or works. Modified works should carry a notice stating that you changed the software and should note the date and nature of any such change. Please explicitly acknowledge the National Institute of Standards and Technology as the source of the software.
>
> NIST-developed software is expressly provided "AS IS." NIST MAKES NO WARRANTY OF ANY KIND, EXPRESS, IMPLIED, IN FACT, OR ARISING BY OPERATION OF LAW, INCLUDING, WITHOUT LIMITATION, THE IMPLIED WARRANTY OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, NON-INFRINGEMENT, AND DATA ACCURACY. NIST NEITHER REPRESENTS NOR WARRANTS THAT THE OPERATION OF THE SOFTWARE WILL BE UNINTERRUPTED OR ERROR-FREE, OR THAT ANY DEFECTS WILL BE CORRECTED. NIST DOES NOT WARRANT OR MAKE ANY REPRESENTATIONS REGARDING THE USE OF THE SOFTWARE OR THE RESULTS THEREOF, INCLUDING BUT NOT LIMITED TO THE CORRECTNESS, ACCURACY, RELIABILITY, OR USEFULNESS OF THE SOFTWARE.
>
> You are solely responsible for determining the appropriateness of using and distributing the software and you assume all risks associated with its use, including but not limited to the risks and costs of program errors, compliance with applicable laws, damage to or loss of data, programs or equipment, and the unavailability or interruption of operation. This software is not intended to be used in any situation where a failure could cause risk of injury or damage to property. The software developed by NIST employees is not subject to copyright protection within the United States.
