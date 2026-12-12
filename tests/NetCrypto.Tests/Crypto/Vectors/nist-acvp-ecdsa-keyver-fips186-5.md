# NIST ACVP ECDSA KeyVer FIPS 186-5

The adjacent JSON is the complete, byte-for-byte `internalProjection.json` published
by the National Institute of Standards and Technology (NIST). It is pinned to
[ACVP-Server commit `a9496ad1031556369a9d2c1f20371ff2f50783c0`](https://github.com/usnistgov/ACVP-Server/blob/a9496ad1031556369a9d2c1f20371ff2f50783c0/gen-val/json-files/ECDSA-KeyVer-FIPS186-5/internalProjection.json).

SHA-256 `b8c47508838e8fb9f57eac1fbfda75a4f0b7d340e3a685bc667a19fc8c8c4aaa`.

The test selects every case in the P-256, P-384 and P-521 AFT groups. Each group
contains a valid point and the published `x or y out of range` and
`point not on curve` categories. It supplies the public coordinates in SEC1 form
without changing their bytes. The normalizer returns the original array for
overwidth inputs and rejects fixed-width invalid points. The sample private values
in the original file are unused by the test.

## License

NIST-developed software is provided by NIST as a public service. You may use, copy, and distribute copies of the software in any medium, provided that you keep intact this entire notice. You may improve, modify, and create derivative works of the software or any portion of the software, and you may copy and distribute such modifications or works. Modified works should carry a notice stating that you changed the software and should note the date and nature of any such change. Please explicitly acknowledge the National Institute of Standards and Technology as the source of the software.

NIST-developed software is expressly provided "AS IS." NIST MAKES NO WARRANTY OF ANY KIND, EXPRESS, IMPLIED, IN FACT, OR ARISING BY OPERATION OF LAW, INCLUDING, WITHOUT LIMITATION, THE IMPLIED WARRANTY OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, NON-INFRINGEMENT, AND DATA ACCURACY. NIST NEITHER REPRESENTS NOR WARRANTS THAT THE OPERATION OF THE SOFTWARE WILL BE UNINTERRUPTED OR ERROR-FREE, OR THAT ANY DEFECTS WILL BE CORRECTED. NIST DOES NOT WARRANT OR MAKE ANY REPRESENTATIONS REGARDING THE USE OF THE SOFTWARE OR THE RESULTS THEREOF, INCLUDING BUT NOT LIMITED TO THE CORRECTNESS, ACCURACY, RELIABILITY, OR USEFULNESS OF THE SOFTWARE.

You are solely responsible for determining the appropriateness of using and distributing the software and you assume all risks associated with its use, including but not limited to the risks and costs of program errors, compliance with applicable laws, damage to or loss of data, programs or equipment, and the unavailability or interruption of operation. This software is not intended to be used in any situation where a failure could cause risk of injury or damage to property. The software developed by NIST employees is not subject to copyright protection within the United States.
