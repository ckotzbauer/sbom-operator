## Version 0.53.1 (2026-12-29)

### Bug fixes

* [[`32800fb4`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/32800fb4)] - **fix**: keep library&#x2F; namespace when using registry proxy (#1182)

### Dependency updates

* [[`e23088f7`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/e23088f7)] - **deps**: update ckotzbauer&#x2F;sbom-operator digest to 9b51a6f (#1180)
* [[`9b51a6fe`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/9b51a6fe)] - **deps**: update ckotzbauer&#x2F;sbom-operator digest to 28c8772 (#1179)
* [[`28c8772d`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/28c8772d)] - **deps**: update aws-sdk-go-v2 monorepo (#1166)
* [[`249fe9a4`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/249fe9a4)] - **deps**: update ckotzbauer&#x2F;sbom-operator digest to 6942350 (#1174)


## Version 0.53.0 (2026-12-22)

### Dependency updates

* [[`c0b9c807`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/c0b9c807)] - **deps**: update ckotzbauer&#x2F;helm-charts digest to 06a9ee9 (#1170)
* [[`4fcfa9dd`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4fcfa9dd)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v1.58.0 (#1172)
* [[`11f68548`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/11f68548)] - **deps**: update ckotzbauer&#x2F;sbom-operator digest to 484b0a1 (#1155)

### Common changes

* [[`484b0a15`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/484b0a15)] - **dtrack**: add templated project tags (#1168)
* [[`22120386`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/22120386)] - **dtrack**: retry project update without isLatest on 403 (#1167)


## Version 0.52.0 (2026-12-16)

### Features and improvements

* [[`f4230f8e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/f4230f8e)] - **feat**: add anonymous-registries config to skip pull-secret auth for scannable registry hosts (#1162)
* [[`43945fe5`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/43945fe5)] - **feat**: add namespaces option to run with namespace-scoped permissions (#1160)
* [[`a7108515`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/a7108515)] - **feat**: Allow setting dtrack parent project via name (#1158)

### Dependency updates

* [[`08c7cc77`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/08c7cc77)] - **deps**: update aws-sdk-go-v2 monorepo (#1164)
* [[`fbffec33`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/fbffec33)] - **deps**: update ckotzbauer&#x2F;helm-charts digest to 64183df (#1163)

### Common changes

* [[`b937cb08`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b937cb08)] - **dtrack**: make deployment-timestamp intervals consistent on rollback, restart and reconcile (#1159)


## Version 0.51.1 (2026-12-08)

### Dependency updates

* [[`448a43de`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/448a43de)] - **deps**: update alpine docker tag to v3.25 (#1156)
* [[`7de59b11`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/7de59b11)] - **deps**: update module modernc.org&#x2F;sqlite to v1.64.0 (#1154)
* [[`0d121553`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/0d121553)] - **deps**: update ckotzbauer&#x2F;actions-toolkit action to v0.58.4 (#1153)
* [[`76e8688c`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/76e8688c)] - **deps**: update aws-sdk-go-v2 monorepo (#1152)
* [[`d40cb342`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d40cb342)] - **deps**: update ckotzbauer&#x2F;sbom-operator digest to dc627ab (#1151)
* [[`3fc76558`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/3fc76558)] - **deps**: update ckotzbauer&#x2F;helm-charts digest to 0588713 (#1150)


## Version 0.51.0 (2026-12-02)

### Features and improvements

* [[`262ebbbb`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/262ebbbb)] - **feat**: Support direct in-toto sbom attestation statements (#1110)

### Dependency updates

* [[`9e5068ab`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/9e5068ab)] - **deps**: update ckotzbauer&#x2F;sbom-operator digest to 6bcc006 (#1147)
* [[`9e7a2b14`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/9e7a2b14)] - **deps**: update ckotzbauer&#x2F;helm-charts digest to d89235f (#1138)
* [[`71973f1c`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/71973f1c)] - **deps**: update aws-sdk-go-v2 monorepo (#1148)
* [[`af45ac32`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/af45ac32)] - **deps**: update sigstore&#x2F;cosign-installer action to v4.1.4 (#1143)
* [[`6bcc0061`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/6bcc0061)] - **deps**: update ckotzbauer&#x2F;sbom-operator digest to 65b7143 (#1146)
* [[`65b71431`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/65b71431)] - **deps**: update ckotzbauer&#x2F;sbom-operator digest to 8040642 (#1145)
* [[`80406426`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/80406426)] - **deps**: update module modernc.org&#x2F;sqlite to v1.63.0 (#1144)
* [[`59076647`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/59076647)] - **deps**: update kubernetes versions to v0.37.3 (#1142)
* [[`8e705421`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/8e705421)] - **deps**: update ckotzbauer&#x2F;actions-toolkit action to v0.58.3 (#1141)
* [[`47a5aeb9`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/47a5aeb9)] - **deps**: update aws-sdk-go-v2 monorepo (#1140)
* [[`2eefc7ad`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/2eefc7ad)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libstandard digest to 5663f19 (#1139)
* [[`e07126a8`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/e07126a8)] - **deps**: update ckotzbauer&#x2F;sbom-operator digest to 2128c22 (#1135)

### Common changes

* [[`dd02b0dd`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/dd02b0dd)] - **dtrack,processor**: prevent deactivation of updated mutable version (#1137)
* [[`2128c22f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/2128c22f)] - **kubernetes**: keep container images in pod informer transform (#1136)
* [[`b3a2e272`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b3a2e272)] - **processor**: handle unannotated write-only targets and partial LoadImages failures during reconcile (#1149)


## Version 0.50.2 (2026-11-24)

### Dependency updates

* [[`c5ed5060`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/c5ed5060)] - **deps**: update ckotzbauer&#x2F;sbom-operator digest to e61d33b (#1133)
* [[`e61d33b4`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/e61d33b4)] - **deps**: update module github.com&#x2F;aws&#x2F;aws-sdk-go-v2&#x2F;config to v1.33.21 (#1134)
* [[`c15513d4`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/c15513d4)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v1.57.2 (#1132)
* [[`22853607`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/22853607)] - **deps**: update module github.com&#x2F;anchore&#x2F;stereoscope to v0.4.2 (#1131)
* [[`e48473e9`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/e48473e9)] - **deps**: update ckotzbauer&#x2F;actions-toolkit action to v0.58.2 (#1130)
* [[`d60addc7`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d60addc7)] - **deps**: update aws-sdk-go-v2 monorepo (#1129)
* [[`4f58b118`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4f58b118)] - **deps**: update ckotzbauer&#x2F;sbom-operator digest to 7082211 (#1124)
* [[`83c50d21`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/83c50d21)] - **deps**: update ckotzbauer&#x2F;helm-charts digest to 20008a8 (#1128)


## Version 0.50.1 (2026-11-20)

### Dependency updates

* [[`264d8b0d`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/264d8b0d)] - **deps**: update ckotzbauer&#x2F;actions-toolkit action to v0.58.1 (#993)
* [[`809b2fd9`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/809b2fd9)] - **deps**: update alpine:3.24 docker digest to f59abe6 (#1103)

### Common changes

* [[`689750bd`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/689750bd)] - **dtrack**: scan with Syft for incompatible fetched SBOMs (#1126)
* [[`8b2b3fbf`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/8b2b3fbf)] - **dtrack**: preserve tag in Dependency-Track version for tag@digest images (#1123)
* [[`85638675`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/85638675)] - **oci**: scope cloud registry credentials to verified host (GHSA-mj53-xx5r-q8h2) (#1127)


## Version 0.50.0 (2026-11-17)

### Features and improvements

* [[`4642652c`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4642652c)] - **feat**: syft scanning catalogers configuration incl. per sbom scope configuration (#1088)

### Dependency updates

* [[`7e5f9a2e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/7e5f9a2e)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to e397061 (#1125)
* [[`f567a2ef`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/f567a2ef)] - **deps**: update ckotzbauer&#x2F;sbom-operator digest to 5635e9e (#1122)
* [[`5635e9e1`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/5635e9e1)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v1.57.1 (#1117)
* [[`d85dd26e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d85dd26e)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 47ce03d (#1107)
* [[`449554af`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/449554af)] - **deps**: update module golang.org&#x2F;x&#x2F;oauth2 to v0.38.0 (#1118)
* [[`f5e784a8`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/f5e784a8)] - **deps**: update module modernc.org&#x2F;sqlite to v1.62.0 (#1119)
* [[`3751540b`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/3751540b)] - **deps**: update ckotzbauer&#x2F;helm-charts digest to f692f77 (#1115)
* [[`62ab13a5`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/62ab13a5)] - **deps**: update module go.opentelemetry.io&#x2F;otel&#x2F;sdk to v1.47.0 [security] (#1120)
* [[`0fa4698a`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/0fa4698a)] - **deps**: update aws-sdk-go-v2 monorepo (#1108)
* [[`824913b4`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/824913b4)] - **deps**: update ckotzbauer&#x2F;sbom-operator digest to b9b8a2b (#1116)

### Common changes

* [[`3ea46f05`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/3ea46f05)] - **dtrack**: support workload identity federation (#1109)
* [[`528fd701`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/528fd701)] - **dtrack**: templated project names support sprig template extensions (#1112)


## Version 0.49.1 (2026-11-10)

### Dependency updates

* [[`3b017b43`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/3b017b43)] - **deps**: update ckotzbauer&#x2F;sbom-operator digest to 52333e9 (#1104)
* [[`52333e93`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/52333e93)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v1.57.0 (#1106)
* [[`ca66bead`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ca66bead)] - **deps**: update module github.com&#x2F;anchore&#x2F;stereoscope to v0.4.1 (#1105)
* [[`158c42be`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/158c42be)] - **deps**: update aws-sdk-go-v2 monorepo (#1102)
* [[`113d2cb3`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/113d2cb3)] - **deps**: update ckotzbauer&#x2F;sbom-operator digest to ea9acd6 (#1100)
* [[`ea9acd6f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ea9acd6f)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libstandard digest to f658aca (#1101)
* [[`8547be00`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/8547be00)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v1.56.0 (#1098)
* [[`34acf935`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/34acf935)] - **deps**: update ckotzbauer&#x2F;helm-charts digest to 0fe8cf6 (#1099)
* [[`a5412ad5`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/a5412ad5)] - **deps**: update sigstore&#x2F;cosign-installer action to v4.1.3 (#1096)
* [[`e85acfda`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/e85acfda)] - **deps**: update module github.com&#x2F;anchore&#x2F;stereoscope to v0.4.0 (#1097)
* [[`e41ce624`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/e41ce624)] - **deps**: update module modernc.org&#x2F;sqlite to v1.61.1 (#1095)
* [[`2e34f6c3`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/2e34f6c3)] - **deps**: update aws-sdk-go-v2 monorepo (#1094)
* [[`2bccc376`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/2bccc376)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libstandard digest to e5878f5 (#1093)
* [[`b5c48dc4`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b5c48dc4)] - **deps**: update ckotzbauer&#x2F;sbom-operator digest to 251e2cc (#1092)
* [[`4045ee29`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4045ee29)] - **deps**: update ckotzbauer&#x2F;helm-charts digest to 2062650 (#1091)

### Common changes

* [[`251e2cc9`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/251e2cc9)] - **dtrack**: match tags exactly in containsTag (#1090)


## Version 0.49.0 (2026-11-03)

### Features and improvements

* [[`5ffcc241`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/5ffcc241)] - **feat**: global naming template (#1077)
* [[`c9adce49`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/c9adce49)] - **feat**: Consider namespaces separation (#1073)

### Bug fixes

* [[`3cd36b3b`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/3cd36b3b)] - **fix**: more standardized alignment for sbom attestations (#1074)

### Dependency updates

* [[`0d56b29b`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/0d56b29b)] - **deps**: update aws-sdk-go-v2 monorepo (#1086)
* [[`1aee4031`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/1aee4031)] - **deps**: update ckotzbauer&#x2F;sbom-operator digest to 6760390 (#1085)
* [[`67603909`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/67603909)] - **deps**: update ckotzbauer&#x2F;sbom-operator digest to 77c5a8e (#1084)
* [[`77c5a8ed`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/77c5a8ed)] - **deps**: update ckotzbauer&#x2F;sbom-operator digest to 42b794e (#1083)
* [[`42b794e1`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/42b794e1)] - **deps**: update ckotzbauer&#x2F;sbom-operator digest to 8a9249c (#1082)
* [[`8a9249cc`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/8a9249cc)] - **deps**: update module github.com&#x2F;go-jose&#x2F;go-jose&#x2F;v4 to v4.1.6 [security] (#1076)
* [[`bb2466ed`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/bb2466ed)] - **deps**: update alpine:3.24 docker digest to be26560 (#1068)
* [[`6d65e6e9`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/6d65e6e9)] - **deps**: update ckotzbauer&#x2F;sbom-operator digest to ab1ef6b (#1081)
* [[`ab1ef6bf`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ab1ef6bf)] - **deps**: update kubernetes versions to v0.37.2 (#1080)
* [[`7fcaff37`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/7fcaff37)] - **deps**: update ckotzbauer&#x2F;helm-charts digest to 7f6bef0 (#1055)
* [[`4f9380c4`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4f9380c4)] - **deps**: update aws-sdk-go-v2 monorepo (#1079)
* [[`8e5ece4e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/8e5ece4e)] - **deps**: update ckotzbauer&#x2F;sbom-operator digest to 5ffcc24 (#1078)

### Common changes

* [[`b3451e28`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b3451e28)] - **chore**: Feat&#x2F;deployment property timestamp (#1054)
* [[`bcd33d0d`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/bcd33d0d)] - **dtrack**: Configurable deployment timestamps for DTrack (#1087)
* [[`04f958f9`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/04f958f9)] - **dtrack**: correct deployment interval lifecycle after #1054 merge
* [[`31e81de8`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/31e81de8)] - **dtrack**: template naming (#1075)
* [[`bc1c084f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/bc1c084f)] - **kubernetes**: normalize image id in pod annotations
* [[`32829da8`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/32829da8)] - **processor**: drop ineffectual allImages initialization
* [[`094386c2`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/094386c2)] - **processor**: keep all running container images during initial sync
* [[`6376a4bd`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/6376a4bd)] - **processor**: retry failed scans and annotate only successful containers
* [[`d31c9598`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d31c9598)] - **syft**: close source before wiping &#x2F;tmp


## Version 0.48.0 (2026-10-27)

### Dependency updates

* [[`c07d0732`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/c07d0732)] - **deps**: update ckotzbauer&#x2F;sbom-operator digest to 4fb9a41 (#1071)
* [[`4fb9a418`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4fb9a418)] - **deps**: update ckotzbauer&#x2F;sbom-operator digest to 2279641 (#1070)
* [[`22796419`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/22796419)] - **deps**: update ckotzbauer&#x2F;sbom-operator digest to 8195aea (#1067)
* [[`8195aeae`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/8195aeae)] - **deps**: update aws-sdk-go-v2 monorepo (#1066)
* [[`7a0be61e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/7a0be61e)] - **deps**: update ckotzbauer&#x2F;sbom-operator digest to 9108f32 (#1062)
* [[`9108f32e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/9108f32e)] - **deps**: update module modernc.org&#x2F;sqlite to v1.61.0 (#1061)
* [[`39a4fb5a`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/39a4fb5a)] - **deps**: update module github.com&#x2F;aws&#x2F;aws-sdk-go-v2&#x2F;service&#x2F;ecr to v1.66.5 (#1058)
* [[`194b1776`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/194b1776)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v1.55.0 (#1060)
* [[`5abfcd95`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/5abfcd95)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libk8soci digest to d2781e9 (#1057)
* [[`0b853be8`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/0b853be8)] - **deps**: update ckotzbauer&#x2F;sbom-operator digest to 698dbeb (#1056)
* [[`698dbebc`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/698dbebc)] - **deps**: update ckotzbauer&#x2F;sbom-operator digest to 0a69065 (#1051)

### Common changes

* [[`e963ece7`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/e963ece7)] - **dtrack**: Global configuration per pod for parent projects (#1053)


## Version 0.47.0 (2026-10-20)

### Features and improvements

* [[`3180fc6d`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/3180fc6d)] - **feat**: SBOM download from oci cosign attestation if found including additional SBOMs which are found there (#1044)

### Dependency updates

* [[`0a690656`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/0a690656)] - **deps**: update ckotzbauer&#x2F;sbom-operator digest to f3cca52 (#1050)
* [[`f3cca523`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/f3cca523)] - **deps**: update ckotzbauer&#x2F;sbom-operator digest to 8ad567f (#1049)
* [[`8ad567f4`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/8ad567f4)] - **deps**: update ckotzbauer&#x2F;sbom-operator digest to bcc9cca (#1048)
* [[`bcc9ccac`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/bcc9ccac)] - **deps**: update ckotzbauer&#x2F;sbom-operator digest to 3180fc6 (#1041)
* [[`7152f889`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/7152f889)] - **deps**: update ckotzbauer&#x2F;helm-charts digest to b76af01 (#1045)
* [[`62bf799a`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/62bf799a)] - **deps**: update aws-sdk-go-v2 monorepo (#1047)
* [[`924c65c7`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/924c65c7)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to f0251eb (#1046)

### Common changes

* [[`d7966b73`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d7966b73)] - **target&#x2F;dtrack**: respect multi-cluster tags, when deactivating siblings (#1043)


## Version 0.46.1 (2026-10-13)

### Dependency updates

* [[`21e897dd`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/21e897dd)] - **deps**: update ckotzbauer&#x2F;helm-charts digest to c759e72 (#1042)
* [[`853406c0`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/853406c0)] - **deps**: update aws-sdk-go-v2 monorepo (#1040)
* [[`b321bcf0`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b321bcf0)] - **deps**: update ckotzbauer&#x2F;sbom-operator digest to 49a33e2 (#1039)
* [[`49a33e25`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/49a33e25)] - **deps**: update alpine:3.24 docker digest to 294b683 (#940)
* [[`ba3ccc29`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ba3ccc29)] - **deps**: update ckotzbauer&#x2F;sbom-operator digest to e34a029 (#1038)
* [[`e34a0295`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/e34a0295)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v1.54.1 (#1036)
* [[`60581566`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/60581566)] - **deps**: update ckotzbauer&#x2F;sbom-operator digest to b718ea1 (#1037)
* [[`b718ea18`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b718ea18)] - **deps**: update aws-sdk-go-v2 monorepo (#1035)
* [[`e6f941eb`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/e6f941eb)] - **deps**: update ckotzbauer&#x2F;sbom-operator digest to 8f7bf0a (#1033)
* [[`d9ed0aa6`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d9ed0aa6)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libstandard digest to 4e17604 (#1034)
* [[`0d53b35c`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/0d53b35c)] - **deps**: update ckotzbauer&#x2F;helm-charts digest to 9c3e88c (#1032)
* [[`8f7bf0a9`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/8f7bf0a9)] - **deps**: update module github.com&#x2F;anchore&#x2F;stereoscope to v0.3.4 (#1030)
* [[`5d08f9a2`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/5d08f9a2)] - **deps**: update ckotzbauer&#x2F;sbom-operator digest to 91ebeac (#1029)


## Version 0.46.0 (2026-10-06)

### Features and improvements

* [[`2c258c12`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/2c258c12)] - **feat**: allow disabling CPE identifiers in syft-generated SBOMs (#1022)

### Dependency updates

* [[`4371171b`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4371171b)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v1.53.0 (#1031)
* [[`91ebeac6`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/91ebeac6)] - **deps**: update ckotzbauer&#x2F;sbom-operator digest to af0742f (#1028)
* [[`af0742fb`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/af0742fb)] - **deps**: update ckotzbauer&#x2F;sbom-operator digest to 6d8a369 (#1027)
* [[`6d8a3698`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/6d8a3698)] - **deps**: update ckotzbauer&#x2F;sbom-operator digest to 61e1315 (#1026)
* [[`61e13157`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/61e13157)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v1.52.0 (#1017)
* [[`2fa93a64`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/2fa93a64)] - **deps**: update module modernc.org&#x2F;sqlite to v1.60.1 (#1025)
* [[`e956baf2`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/e956baf2)] - **deps**: update aws-sdk-go-v2 monorepo (#1021)
* [[`a945fe37`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/a945fe37)] - **deps**: update ckotzbauer&#x2F;sbom-operator digest to 0d82f83 (#1024)
* [[`0fef32d0`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/0fef32d0)] - **deps**: update ckotzbauer&#x2F;helm-charts digest to 1c4b873 (#1023)
* [[`0d82f83e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/0d82f83e)] - **deps**: pin dependencies (#893)


## Version 0.45.5 (2026-09-29)

### Dependency updates

* [[`a4507306`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/a4507306)] - **deps**: update kubernetes versions to v0.37.1 (#1020)
* [[`e7efd68d`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/e7efd68d)] - **deps**: update module modernc.org&#x2F;sqlite to v1.59.0 (#1015)
* [[`e38dd29e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/e38dd29e)] - **deps**: update module github.com&#x2F;containerd&#x2F;containerd&#x2F;v2 to v2.3.6 [security] (#1019)
* [[`973e7d13`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/973e7d13)] - **deps**: update module github.com&#x2F;containerd&#x2F;containerd to v1.7.36 [security] (#1018)


## Version 0.45.4 (2026-09-22)

### Dependency updates

* [[`3e5c78f4`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/3e5c78f4)] - **deps**: update module github.com&#x2F;anchore&#x2F;stereoscope to v0.3.2 (#1016)
* [[`d88c57c1`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d88c57c1)] - **deps**: update aws-sdk-go-v2 monorepo (#1014)
* [[`dbc7b215`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/dbc7b215)] - **deps**: update module go.opentelemetry.io&#x2F;otel&#x2F;sdk to v1.45.0 [security] (#1013)


## Version 0.45.3 (2026-09-15)

### Dependency updates

* [[`36eae4e4`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/36eae4e4)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v1.51.1 (#1002)
* [[`9c4e263b`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/9c4e263b)] - **deps**: update aws-sdk-go-v2 monorepo (#1012)
* [[`b4f8c3c6`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b4f8c3c6)] - **deps**: update module modernc.org&#x2F;sqlite to v1.58.0 (#1005)
* [[`4f9ec4c0`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4f9ec4c0)] - **deps**: update module golang.org&#x2F;x&#x2F;oauth2 to v0.37.0 (#1011)
* [[`a7e877be`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/a7e877be)] - **deps**: update kubernetes versions to v0.37.0 (#995)
* [[`1f578183`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/1f578183)] - **deps**: update aws-sdk-go-v2 monorepo (#1004)
* [[`9d717789`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/9d717789)] - **deps**: update module github.com&#x2F;google&#x2F;go-containerregistry to v0.22.1 (#1010)
* [[`9370ead5`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/9370ead5)] - **deps**: update module github.com&#x2F;anchore&#x2F;stereoscope to v0.3.1 (#1001)
* [[`1f2a3b49`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/1f2a3b49)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 85c1c22 (#1009)
* [[`5153a982`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/5153a982)] - **deps**: update module google.golang.org&#x2F;grpc to v1.83.2 [security] (#1008)
* [[`f4c00691`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/f4c00691)] - **deps**: update module github.com&#x2F;containerd&#x2F;containerd&#x2F;v2 to v2.3.5 [security] (#1007)
* [[`c01fb422`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/c01fb422)] - **deps**: update module github.com&#x2F;containerd&#x2F;containerd to v1.7.35 [security] (#1006)


## Version 0.45.2 (2026-09-08)

### Dependency updates

* [[`85edde33`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/85edde33)] - **deps**: update module google.golang.org&#x2F;grpc to v1.83.1 [security] (#1003)


## Version 0.45.1 (2026-09-01)

### Dependency updates

* [[`ed5d21a8`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ed5d21a8)] - **deps**: update aws-sdk-go-v2 monorepo (#1000)
* [[`fa0927c1`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/fa0927c1)] - **deps**: update module github.com&#x2F;sirupsen&#x2F;logrus to v1.10.2 (#998)
* [[`f05aeae0`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/f05aeae0)] - **deps**: update module github.com&#x2F;google&#x2F;go-containerregistry to v0.22.0 (#999)
* [[`0ce985e3`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/0ce985e3)] - **deps**: update aws-sdk-go-v2 monorepo (#996)
* [[`14e504f9`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/14e504f9)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to e88cd73 (#994)

### Common changes

* [[`8ae1ccb4`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/8ae1ccb4)] - **internal&#x2F;dtrack**: add missing parameter (#997)


## Version 0.45.0 (2026-08-25)

### Dependency updates

* [[`8a1cdc01`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/8a1cdc01)] - **deps**: update module modernc.org&#x2F;sqlite to v1.57.0 (#991)
* [[`5aa15c19`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/5aa15c19)] - **deps**: update module github.com&#x2F;sirupsen&#x2F;logrus to v1.10.1 (#990)
* [[`b986c216`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b986c216)] - **deps**: update module github.com&#x2F;stretchr&#x2F;testify to v1.12.0 (#989)
* [[`f6281a47`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/f6281a47)] - **deps**: update aws-sdk-go-v2 monorepo (#988)
* [[`10f44f73`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/10f44f73)] - **deps**: update module github.com&#x2F;moby&#x2F;go-archive to v0.3.0 [security] (#987)

### Common changes

* [[`f22d13d7`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/f22d13d7)] - **target&#x2F;dtrack**: make version optional in parent project annotation (#981)
* [[`8fef7582`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/8fef7582)] - **target&#x2F;dtrack**: manage project&#39;s active&#x2F;isLatest state (#982)


## Version 0.44.5 (2026-08-18)

### Dependency updates

* [[`88ee2c20`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/88ee2c20)] - **deps**: update module github.com&#x2F;sirupsen&#x2F;logrus to v1.10.0 (#986)
* [[`8274b134`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/8274b134)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to c1d0aac (#985)
* [[`861db119`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/861db119)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v1.51.0 (#984)
* [[`d54c02f8`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d54c02f8)] - **deps**: update aws-sdk-go-v2 monorepo (#983)


## Version 0.44.4 (2026-08-11)

### Bug fixes

* [[`d5c757a0`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d5c757a0)] - **fix**: warn on incompatible dtrack SBOM version (#973)

### Dependency updates

* [[`9ff619b1`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/9ff619b1)] - **deps**: update module github.com&#x2F;google&#x2F;go-containerregistry to v0.21.9 (#978)
* [[`1ac517b1`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/1ac517b1)] - **deps**: update aws-sdk-go-v2 monorepo (#977)
* [[`48c43dd5`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/48c43dd5)] - **deps**: update module github.com&#x2F;go-git&#x2F;go-git&#x2F;v5 to v5.19.2 [security] (#976)
* [[`2967d723`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/2967d723)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v1.50.0 (#969)
* [[`3af5172b`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/3af5172b)] - **deps**: update module modernc.org&#x2F;sqlite to v1.56.0 (#975)
* [[`9d7a4d32`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/9d7a4d32)] - **deps**: update module github.com&#x2F;google&#x2F;go-containerregistry to v0.21.8 (#974)
* [[`7d68b23f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/7d68b23f)] - **deps**: update aws-sdk-go-v2 monorepo (#971)


## Version 0.44.3 (2026-08-04)

### Dependency updates

* [[`15c33b72`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/15c33b72)] - **deps**: update module modernc.org&#x2F;sqlite to v1.55.0 (#970)
* [[`14a573cf`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/14a573cf)] - **deps**: update aws-sdk-go-v2 monorepo (#968)
* [[`0c49e8c2`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/0c49e8c2)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to b88d891 (#967)


## Version 0.44.2 (2026-07-28)

### Dependency updates

* [[`39f6b60e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/39f6b60e)] - **deps**: update kubernetes versions to v0.36.3 (#966)
* [[`f70a524f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/f70a524f)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v1.49.0 (#964)
* [[`d3693095`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d3693095)] - **deps**: update module github.com&#x2F;anchore&#x2F;stereoscope to v0.3.0 (#963)
* [[`dbf93550`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/dbf93550)] - **deps**: update module google.golang.org&#x2F;grpc to v1.82.1 [security] (#965)
* [[`98d11d9a`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/98d11d9a)] - **deps**: update aws-sdk-go-v2 monorepo (#962)
* [[`08211536`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/08211536)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 764159d (#961)


## Version 0.44.1 (2026-07-21)

### Dependency updates

* [[`ee7e286c`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ee7e286c)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v1.48.0 (#960)
* [[`bbcbac49`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/bbcbac49)] - **deps**: update module modernc.org&#x2F;sqlite to v1.54.0 (#959)
* [[`42a4bef6`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/42a4bef6)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libstandard digest to a559dec (#958)
* [[`7fd2378e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/7fd2378e)] - **deps**: update aws-sdk-go-v2 monorepo (#957)


## Version 0.44.0 (2026-07-17)

### Features and improvements

* [[`fde05ef2`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/fde05ef2)] - **feat**: add configurable SBOM specification versions (#956)

### Dependency updates

* [[`6fccb7a5`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/6fccb7a5)] - **deps**: update alpine:latest docker digest to 28bd5fe (#931)
* [[`563e4be8`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/563e4be8)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 9ea1abe (#954)


## Version 0.43.7 (2026-07-14)

### Dependency updates

* [[`6a2af9ba`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/6a2af9ba)] - **deps**: update module github.com&#x2F;aws&#x2F;aws-sdk-go-v2&#x2F;config to v1.32.29 (#953)
* [[`5d12e882`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/5d12e882)] - **deps**: update aws-sdk-go-v2 monorepo (#952)


## Version 0.43.6 (2026-07-07)

### Dependency updates

* [[`b2bc2c2d`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b2bc2c2d)] - **deps**: update aws-sdk-go-v2 monorepo (#951)
* [[`8dc82160`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/8dc82160)] - **deps**: update imjasonh&#x2F;setup-crane action to v0.7 (#950)
* [[`aacf1705`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/aacf1705)] - **deps**: update aws-sdk-go-v2 monorepo (#949)
* [[`86350c35`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/86350c35)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libstandard digest to 4e449e1 (#948)
* [[`3bd8ae70`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/3bd8ae70)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v1.46.0 (#947)


## Version 0.43.5 (2026-06-30)

### Dependency updates

* [[`aefbb29b`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/aefbb29b)] - **deps**: update module github.com&#x2F;anchore&#x2F;stereoscope to v0.2.2 (#946)
* [[`26eba9ab`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/26eba9ab)] - **deps**: update module modernc.org&#x2F;sqlite to v1.53.0 (#945)


## Version 0.43.4 (2026-06-23)

### Dependency updates

* [[`37341f9e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/37341f9e)] - **deps**: update module github.com&#x2F;google&#x2F;go-containerregistry to v0.21.7 (#942)
* [[`17236ca9`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/17236ca9)] - **deps**: update module github.com&#x2F;containerd&#x2F;containerd&#x2F;v2 to v2.3.2 [security] (#944)
* [[`68045193`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/68045193)] - **deps**: update module github.com&#x2F;containerd&#x2F;containerd to v1.7.33 [security] (#943)
* [[`aeed88dc`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/aeed88dc)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to c48552f (#937)
* [[`838cf05f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/838cf05f)] - **deps**: update kubernetes versions to v0.36.2 (#941)


## Version 0.43.3 (2026-06-19)

### Dependency updates

* [[`4120bc48`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4120bc48)] - **deps**: downgrade go-containerregistry to v0.21.5 (#930)


## Version 0.43.2 (2026-06-16)

### Dependency updates

* [[`825944d1`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/825944d1)] - **deps**: update aws-sdk-go-v2 monorepo to v1.32.25 (#936)
* [[`987086c4`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/987086c4)] - **deps**: update alpine docker tag to v3.24 (#935)
* [[`2d30705f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/2d30705f)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v1.45.1 (#933)
* [[`499f9008`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/499f9008)] - **deps**: update module modernc.org&#x2F;sqlite to v1.52.0 (#934)
* [[`de4d0177`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/de4d0177)] - **deps**: update module github.com&#x2F;anchore&#x2F;stereoscope to v0.2.1 (#932)
* [[`6c1f07b8`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/6c1f07b8)] - **deps**: update aws-sdk-go-v2 monorepo (#926)


## Version 0.43.1 (2026-06-09)

### Dependency updates

* [[`bd7f8267`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/bd7f8267)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 055de63 (#929)
* [[`9564bebb`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/9564bebb)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v1.45.0 (#928)
* [[`0e0924d4`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/0e0924d4)] - **deps**: update imjasonh&#x2F;setup-crane action to v0.6 (#927)


## Version 0.43.0 (2026-06-02)

### Dependency updates

* [[`35d1d157`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/35d1d157)] - **deps**: update module modernc.org&#x2F;sqlite to v1.51.0 (#925)
* [[`7e5852d1`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/7e5852d1)] - **deps**: update module github.com&#x2F;aws&#x2F;aws-sdk-go-v2&#x2F;service&#x2F;ecr to v1.57.2 (#924)
* [[`c9b31dab`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/c9b31dab)] - **deps**: update alpine:latest docker digest to 5b10f43 (#895)
* [[`42337d1f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/42337d1f)] - **deps**: update module github.com&#x2F;containerd&#x2F;containerd&#x2F;v2 to v2.3.1 [security] (#922)

### Common changes

* [[`936c459e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/936c459e)] - **chore**: Clean up CHANGELOG by removing unreleased section
* [[`9125713b`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/9125713b)] - **syft**: add native AWS ECR authentication (#923)


## Version 0.42.5 (2026-05-26)

### Dependency updates

* [[`213243ac`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/213243ac)] - **deps**: update module github.com&#x2F;anchore&#x2F;stereoscope to v0.2.0 (#921)
* [[`6e2614b2`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/6e2614b2)] - **deps**: update module github.com&#x2F;google&#x2F;go-containerregistry to v0.21.6 (#920)
* [[`2146fe1b`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/2146fe1b)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libk8soci digest to 12e4c30 (#919)
* [[`ed7aa31a`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ed7aa31a)] - **deps**: update module github.com&#x2F;go-git&#x2F;go-git&#x2F;v5 to v5.19.1 [security] (#918)
* [[`5ba5c3e3`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/5ba5c3e3)] - **deps**: update module github.com&#x2F;containerd&#x2F;containerd&#x2F;v2 to v2.2.4 [security] (#917)
* [[`8b48f4dd`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/8b48f4dd)] - **deps**: update module github.com&#x2F;containerd&#x2F;containerd to v1.7.32 [security] (#916)


## Version 0.42.4 (2026-05-19)

### Dependency updates

* [[`15d0ebb6`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/15d0ebb6)] - **deps**: update kubernetes versions to v0.36.1 (#913)
* [[`bd7a84ee`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/bd7a84ee)] - **deps**: update module github.com&#x2F;dependencytrack&#x2F;client-go to v0.19.0 (#915)
* [[`f5e269cb`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/f5e269cb)] - **deps**: update module modernc.org&#x2F;sqlite to v1.50.1 (#914)
* [[`07ba38ba`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/07ba38ba)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 74f9aab (#912)
* [[`ea8175ec`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ea8175ec)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libk8soci digest to 71de0ac (#911)
* [[`8018f1e0`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/8018f1e0)] - **deps**: update module github.com&#x2F;go-git&#x2F;go-git&#x2F;v5 to v5.19.0 [security] (#910)


## Version 0.42.3 (2026-05-12)

### Dependency updates

* [[`92e6d403`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/92e6d403)] - **deps**: update sigstore&#x2F;cosign-installer action to v4.1.2 (#909)


## Version 0.42.2 (2026-05-05)

### Dependency updates

* [[`747445d7`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/747445d7)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v1.44.0 (#907)
* [[`5c64eec5`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/5c64eec5)] - **deps**: update module modernc.org&#x2F;sqlite to v1.50.0 (#906)
* [[`25ba8583`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/25ba8583)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v1.43.0 (#904)
* [[`0e7e406a`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/0e7e406a)] - **deps**: update kubernetes versions to v0.36.0 (#905)
* [[`4b0142bb`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4b0142bb)] - **deps**: update module github.com&#x2F;anchore&#x2F;stereoscope to v0.1.23 (#903)
* [[`a0afdc24`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/a0afdc24)] - **deps**: update module modernc.org&#x2F;sqlite to v1.49.1 (#902)


## Version 0.42.1 (2026-04-21)

### Dependency updates

* [[`18c6f512`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/18c6f512)] - **deps**: update kubernetes versions to v0.35.4 (#901)
* [[`7a3b0706`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/7a3b0706)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libk8soci digest to ee428ed (#900)
* [[`147dd7fd`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/147dd7fd)] - **deps**: update module k8s.io&#x2F;apimachinery to v0.35.4 (#898)
* [[`4996b871`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4996b871)] - **deps**: update module github.com&#x2F;go-git&#x2F;go-git&#x2F;v5 to v5.18.0 [security] (#899)
* [[`c395e2c1`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/c395e2c1)] - **deps**: update module github.com&#x2F;google&#x2F;go-containerregistry to v0.21.5 (#897)
* [[`d35f0cf3`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d35f0cf3)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 746e56f (#896)


## Version 0.42.0 (2026-04-16)

### Common changes

* [[`bfa52124`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/bfa52124)] - **dtrack**: Cluster ID prefix only added to short project name (#892)
* [[`35b72c60`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/35b72c60)] - **dtrack**: preserve live projects on cleanup when (name, version) has multiple digests (#890)


## Version 0.41.5 (2026-04-14)

### Build and testing

* [[`7c2031e3`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/7c2031e3)] - **build**: enable caching (#881)

### Dependency updates

* [[`54fe4e3d`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/54fe4e3d)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v1.42.4 (#888)
* [[`8a1da7d1`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/8a1da7d1)] - **deps**: update module modernc.org&#x2F;sqlite to v1.48.2 (#886)
* [[`937d2f1c`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/937d2f1c)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libstandard digest to 1718214 (#884)
* [[`53e1f7e4`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/53e1f7e4)] - **deps**: update module github.com&#x2F;hashicorp&#x2F;go-getter to v1.8.6 [security] (#887)
* [[`8eb0f3ee`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/8eb0f3ee)] - **deps**: update module github.com&#x2F;google&#x2F;go-containerregistry to v0.21.4 (#885)
* [[`524c7337`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/524c7337)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libk8soci digest to e9417ba (#883)
* [[`58b1b91a`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/58b1b91a)] - **deps**: update module modernc.org&#x2F;sqlite to v1.48.0 (#876)
* [[`d8741a16`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d8741a16)] - **deps**: update module github.com&#x2F;aws&#x2F;aws-sdk-go-v2&#x2F;service&#x2F;s3 to v1.97.3 [security] (#879)
* [[`9039dee3`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/9039dee3)] - **deps**: update module go.opentelemetry.io&#x2F;otel&#x2F;sdk to v1.43.0 [security] (#880)
* [[`567ff55d`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/567ff55d)] - **deps**: update module github.com&#x2F;aws&#x2F;aws-sdk-go-v2&#x2F;aws&#x2F;protocol&#x2F;eventstream to v1.7.8 [security] (#878)


## Version 0.41.4 (2026-04-07)

### Dependency updates

* [[`8b24edf1`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/8b24edf1)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libstandard digest to ac2b5dc (#875)
* [[`080789bf`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/080789bf)] - **deps**: update module github.com&#x2F;go-jose&#x2F;go-jose&#x2F;v4 to v4.1.4 [security] (#877)
* [[`edebcf6f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/edebcf6f)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libk8soci digest to 34b5e81 (#874)
* [[`b4864ae2`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b4864ae2)] - **deps**: update module github.com&#x2F;go-git&#x2F;go-git&#x2F;v5 to v5.17.1 [security] (#873)


## Version 0.41.3 (2026-03-31)

### Build and testing

* [[`df276ec1`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/df276ec1)] - **build**: add permissions for actions in scan-grype workflow

### Dependency updates

* [[`1add1575`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/1add1575)] - **deps**: update sigstore&#x2F;cosign-installer action to v4.1.1 (#872)


## Version 0.41.2 (2026-03-24)

### Dependency updates

* [[`fc0ed3e4`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/fc0ed3e4)] - **deps**: update kubernetes versions to v0.35.3 (#870)
* [[`450bff6a`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/450bff6a)] - **deps**: update module modernc.org&#x2F;sqlite to v1.47.0 (#869)
* [[`271d3bbc`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/271d3bbc)] - **deps**: update ckotzbauer&#x2F;actions-toolkit action to v0.55.9 (#868)
* [[`f3d366fe`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/f3d366fe)] - **deps**: update module k8s.io&#x2F;apimachinery to v0.35.3 (#867)
* [[`ed3faa59`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ed3faa59)] - **deps**: update module github.com&#x2F;google&#x2F;go-containerregistry to v0.21.3 (#866)
* [[`38a0a7c1`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/38a0a7c1)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v1.42.3 [security] (#865)


## Version 0.41.1 (2026-03-20)

### Build and testing

* [[`25a6b071`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/25a6b071)] - **build**: remove vcn-scan
* [[`3a3df6e4`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/3a3df6e4)] - **build**: update toolkit
* [[`ee8e8cc4`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ee8e8cc4)] - **build**: add auto-release workflow (#861)
* [[`b5af5f24`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b5af5f24)] - **build**: update actions

### Dependency updates

* [[`32be2f09`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/32be2f09)] - **deps**: update module google.golang.org&#x2F;grpc to v1.79.3 [security] (#864)

### Common changes

* [[`46954221`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/46954221)] - **ci**: trigger bump-chart workflow on release (#862)


## Version 0.41.0 (2026-03-16)

### Features and improvements

* [[`6dd5c7ac`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/6dd5c7ac)] - **feat**: Create unique DT-projects per k8s cluster (#823)

### Bug fixes

* [[`99b48f10`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/99b48f10)] - **fix**: linting issues

### Build and testing

* [[`61949552`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/61949552)] - **build**: update workflows
* [[`0ce2a8d4`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/0ce2a8d4)] - **build**: updated dependencies
* [[`19ddddcc`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/19ddddcc)] - **build**: update tools
* [[`f20dda9e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/f20dda9e)] - **build**: update workflows
* [[`269600ca`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/269600ca)] - **build**: disable scanning

### Dependency updates

* [[`f6af4cc3`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/f6af4cc3)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 7ab1446 (#840)
* [[`ceb7df31`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ceb7df31)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libstandard digest to eadee4e (#860)
* [[`a3956d79`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/a3956d79)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libk8soci digest to 6e609a2 (#859)
* [[`9e5fe36d`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/9e5fe36d)] - **deps**: update ckotzbauer&#x2F;actions-toolkit action to v0.55.1 (#845)
* [[`c61a5791`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/c61a5791)] - **deps**: update module github.com&#x2F;google&#x2F;go-containerregistry to v0.21.2 (#844)
* [[`b41c60fc`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b41c60fc)] - **deps**: update module golang.org&#x2F;x&#x2F;oauth2 to v0.36.0 (#852)
* [[`fcab9313`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/fcab9313)] - **deps**: update module github.com&#x2F;cloudflare&#x2F;circl to v1.6.3 [security] (#846)
* [[`0abd8946`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/0abd8946)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v1.42.1 (#837)
* [[`6227bc23`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/6227bc23)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libk8soci digest to 1beb131 (#851)
* [[`93684b59`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/93684b59)] - **deps**: pin dependencies (#850)
* [[`0f6a6d23`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/0f6a6d23)] - **deps**: update module golang.org&#x2F;x&#x2F;oauth2 to v0.35.0 (#838)
* [[`050f3600`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/050f3600)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libstandard digest to 9154854 (#836)
* [[`1849d34b`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/1849d34b)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v1.41.1 (#835)
* [[`5da57074`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/5da57074)] - **deps**: update module github.com&#x2F;anchore&#x2F;stereoscope to v0.1.19 (#834)
* [[`07ed937b`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/07ed937b)] - **deps**: update module modernc.org&#x2F;sqlite to v1.44.3 (#827)
* [[`ad38c5b3`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ad38c5b3)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v1.40.1 (#831)
* [[`f9b5aa30`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/f9b5aa30)] - **deps**: update module github.com&#x2F;sirupsen&#x2F;logrus to v1.9.4 (#832)
* [[`a21fd7db`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/a21fd7db)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 716be56 (#828)
* [[`63db831f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/63db831f)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v1.40.0 (#826)
* [[`ea6fb085`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ea6fb085)] - **deps**: update module github.com&#x2F;anchore&#x2F;stereoscope to v0.1.17 (#825)
* [[`763e531a`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/763e531a)] - **deps**: update actions&#x2F;checkout digest to 0c366fd (#824)
* [[`d87d3863`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d87d3863)] - **deps**: update module github.com&#x2F;dependencytrack&#x2F;client-go to v0.18.0 (#821)
* [[`6b89b4fb`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/6b89b4fb)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libstandard digest to f0410f1 (#820)
* [[`cc789a4c`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/cc789a4c)] - **deps**: update module modernc.org&#x2F;sqlite to v1.42.2 (#819)
* [[`94ea9927`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/94ea9927)] - **deps**: update module modernc.org&#x2F;sqlite to v1.42.1 (#816)
* [[`0c6ca6ff`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/0c6ca6ff)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v1.39.0 (#818)
* [[`f8e7d77a`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/f8e7d77a)] - **deps**: update sigstore&#x2F;cosign-installer digest to 4d14d7f (#817)
* [[`e649712f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/e649712f)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 944ab1f (#813)
* [[`94c8ec23`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/94c8ec23)] - **deps**: update kubernetes versions to v0.35.0 (#815)
* [[`90e91310`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/90e91310)] - **deps**: update sigstore&#x2F;cosign-installer digest to f148005 (#814)
* [[`7f85ab54`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/7f85ab54)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v1.38.2 (#787)
* [[`4e34df12`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4e34df12)] - **deps**: update module golang.org&#x2F;x&#x2F;oauth2 to v0.34.0 (#812)
* [[`3105f5d7`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/3105f5d7)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 8475f28 (#809)
* [[`645e24ff`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/645e24ff)] - **deps**: update module github.com&#x2F;anchore&#x2F;stereoscope to v0.1.16 (#811)
* [[`fe7eb1b1`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/fe7eb1b1)] - **deps**: update kubernetes versions to v0.34.3 (#810)

### Common changes

* [[`8c260fa5`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/8c260fa5)] - **chore**: Replace scan-snyk with scan-grype and fix workflow permissions (#857)
* [[`e908fea1`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/e908fea1)] - **chore**: migrate cosign signing to v3 bundle format and update actions (#856)
* [[`7e8e1846`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/7e8e1846)] - **chore**: Add CLAUDE.md (#853)
* [[`80cc56b1`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/80cc56b1)] - **config**: migrate config renovate.json (#849)


## Version 0.40.0 (2025-12-06)

### Features and improvements

* [[`6c009d1c`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/6c009d1c)] - **feat**: add timezone data into image (#806)
* [[`9002d489`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/9002d489)] - **feat**: namespace label in Informer mode (#801)
* [[`f2b89f02`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/f2b89f02)] - **feat**: add useShortName option to put short name without registry to dtrack (#800)

### Build and testing

* [[`62647970`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/62647970)] - **build**: updated golang and actions

### Dependency updates

* [[`bdecf4ca`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/bdecf4ca)] - **deps**: update actions&#x2F;checkout digest to 8e8c483 (#802)
* [[`d678b043`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d678b043)] - **deps**: update sigstore&#x2F;cosign-installer digest to 29bcfa8 (#803)
* [[`cf9efd05`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/cf9efd05)] - **deps**: update module github.com&#x2F;google&#x2F;go-containerregistry to v0.20.7 (#804)
* [[`b453216b`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b453216b)] - **deps**: update module github.com&#x2F;spf13&#x2F;cobra to v1.10.2 (#807)
* [[`2a4ce3cb`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/2a4ce3cb)] - **deps**: update alpine docker tag to v3.23 (#808)
* [[`4c5d3460`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4c5d3460)] - **deps**: update module golang.org&#x2F;x&#x2F;oauth2 to v0.33.0 (#779)
* [[`277f908e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/277f908e)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 87e1e73 (#794)
* [[`eca22657`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/eca22657)] - **deps**: update module modernc.org&#x2F;sqlite to v1.40.1 (#791)
* [[`2df4b56c`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/2df4b56c)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libstandard digest to f074bcc (#788)
* [[`2d8db100`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/2d8db100)] - **deps**: update actions&#x2F;checkout digest to 1af3b93 (#789)
* [[`9c54d2d0`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/9c54d2d0)] - **deps**: update module github.com&#x2F;anchore&#x2F;stereoscope to v0.1.13 (#790)
* [[`57263171`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/57263171)] - **deps**: update module github.com&#x2F;containerd&#x2F;containerd to v1.7.29 [security] (#792)
* [[`ab7ba5d0`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ab7ba5d0)] - **deps**: update module github.com&#x2F;opencontainers&#x2F;selinux to v1.13.0 [security] (#793)
* [[`b1848060`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b1848060)] - **deps**: update kubernetes versions to v0.34.2 (#795)
* [[`8e86e0b8`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/8e86e0b8)] - **deps**: update module golang.org&#x2F;x&#x2F;crypto to v0.45.0 [security] (#798)


## Version 0.39.0 (2025-11-28)

### Features and improvements

* [[`ab3d77ea`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ab3d77ea)] - **feat**: allow to specify a default DT parent project (#796)

### Dependency updates

* [[`31109f1d`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/31109f1d)] - **deps**: update sigstore&#x2F;cosign-installer digest to dbac2a8 (#783)
* [[`dee4b7f5`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/dee4b7f5)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to a4bb9ff (#782)
* [[`2632e803`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/2632e803)] - **deps**: update github.com&#x2F;sirupsen&#x2F;logrus digest to b61f268 (#786)
* [[`8c943155`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/8c943155)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v1.34.2 (#785)


## Version 0.38.1 (2025-10-11)

### Bug fixes

* [[`bfd85b7f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/bfd85b7f)] - **fix**: Register SQLite driver for RPM database cataloging (#778)

### Dependency updates

* [[`b3f75d02`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b3f75d02)] - **deps**: update sigstore&#x2F;cosign-installer digest to d7543c9 (#769)
* [[`4056c1ba`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4056c1ba)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to d2f985d (#766)
* [[`52d6fc15`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/52d6fc15)] - **deps**: update actions&#x2F;checkout digest to ff7abcd (#765)
* [[`3885429f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/3885429f)] - **deps**: update github.com&#x2F;sirupsen&#x2F;logrus digest to cb253f3 (#762)


## Version 0.38.0 (2025-10-04)

### Features and improvements

* [[`d2a517f1`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d2a517f1)] - **feat**: Support GKE workload identity for Syft image pulling (#776)

### Bug fixes

* [[`4848240d`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4848240d)] - **fix**: Handle target errors gracefully and prevent cron from getting stuck (#777)

### Build and testing

* [[`7d90a905`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/7d90a905)] - **build**: update dependencies and tools

### Dependency updates

* [[`a460f953`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/a460f953)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to a408d31 (#763)
* [[`d922db37`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d922db37)] - **deps**: update ckotzbauer&#x2F;actions-toolkit action to v0.49.0 (#761)
* [[`b4e31137`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b4e31137)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v1.29.1 (#760)
* [[`be4f70ce`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/be4f70ce)] - **deps**: update module github.com&#x2F;anchore&#x2F;stereoscope to v0.1.8 (#759)
* [[`a8c0331a`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/a8c0331a)] - **deps**: update github.com&#x2F;anchore&#x2F;stereoscope digest to fa91dfc (#757)
* [[`b3ef862f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b3ef862f)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v1.29.0 (#756)
* [[`8be71770`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/8be71770)] - **deps**: update actions&#x2F;checkout digest to 8edcb1b (#746)
* [[`028589ea`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/028589ea)] - **deps**: update alpine docker tag to v3.22 (#744)
* [[`615043b0`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/615043b0)] - **deps**: update kubernetes versions to v0.33.3 (#755)
* [[`1ea7af90`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/1ea7af90)] - **deps**: update sigstore&#x2F;cosign-installer digest to d58896d (#754)
* [[`9d8de428`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/9d8de428)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 645b1fa (#753)
* [[`6294fa4a`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/6294fa4a)] - **deps**: update alpine:3.21 docker digest to b6a6be0 (#752)


## Version 0.37.1 (2025-07-15)

### Dependency updates

* [[`1583d7ff`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/1583d7ff)] - **deps**: update kubernetes versions to v0.33.2 (#738)
* [[`a6ea4913`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/a6ea4913)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 6ae5c78 (#751)
* [[`2af8462d`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/2af8462d)] - **deps**: update module github.com&#x2F;dependencytrack&#x2F;client-go to v0.17.0 (#736)
* [[`34871171`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/34871171)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to b7579e2 (#740)
* [[`0624e6f2`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/0624e6f2)] - **deps**: update github.com&#x2F;sirupsen&#x2F;logrus digest to 70b8093 (#750)
* [[`7636756e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/7636756e)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v1.28.0 (#739)
* [[`d5d1484c`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d5d1484c)] - **deps**: update module github.com&#x2F;anchore&#x2F;stereoscope to v0.1.6 (#737)
* [[`ce422e3a`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ce422e3a)] - **deps**: update sigstore&#x2F;cosign-installer digest to e40248c (#733)
* [[`630b9404`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/630b9404)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libstandard digest to 91ab926 (#747)
* [[`4e9d7b1b`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4e9d7b1b)] - **deps**: update module github.com&#x2F;go-viper&#x2F;mapstructure&#x2F;v2 to v2.3.0 [security] (#749)
* [[`77322425`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/77322425)] - **deps**: update ckotzbauer&#x2F;actions-toolkit action to v0.48.0 (#741)
* [[`c66fd953`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/c66fd953)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 7e4ce0a (#702)
* [[`57bd7fe8`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/57bd7fe8)] - **deps**: update module github.com&#x2F;anchore&#x2F;stereoscope to v0.1.3 (#735)
* [[`a8917745`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/a8917745)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libstandard digest to 04839b4 (#712)
* [[`fea609ae`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/fea609ae)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libk8soci digest to c37ef66 (#720)
* [[`8ef1f17e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/8ef1f17e)] - **deps**: update alpine docker tag to v3.21 (#715)
* [[`f07dd37f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/f07dd37f)] - **deps**: update actions&#x2F;checkout digest to 85e6279 (#706)
* [[`4bc0cf93`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4bc0cf93)] - **deps**: update sigstore&#x2F;cosign-installer digest to d7d6bc7 (#707)

### Common changes

* [[`6ff354ac`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/6ff354ac)] - **dtrack**: client.BOM.PostBom function does not support base64 encoding (#734)


## Version 0.37.0 (2025-04-06)

### Features and improvements

* [[`13db4e7b`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/13db4e7b)] - **feat**: updated versions (#732)

### Bug fixes

* [[`f4864af3`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/f4864af3)] - **fix**: allow upload of BOMs longer than 20000000 chars to dependency-track by using the POST endpoint that supports multipart&#x2F;form-data (#730)

### Build and testing

* [[`080de57b`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/080de57b)] - **build**: version upgrades

### Dependency updates

* [[`8e812358`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/8e812358)] - **deps**: update module golang.org&#x2F;x&#x2F;net to v0.36.0 [security] (#726)
* [[`ddf05837`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ddf05837)] - **deps**: update module golang.org&#x2F;x&#x2F;crypto to v0.31.0 [security] (#717)
* [[`1054cfc6`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/1054cfc6)] - **deps**: update module golang.org&#x2F;x&#x2F;net to v0.33.0 [security] (#719)
* [[`af088ffe`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/af088ffe)] - **deps**: update alpine:3.20 docker digest to beefdbd
* [[`7d549ebb`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/7d549ebb)] - **deps**: update module golang.org&#x2F;x&#x2F;net to v0.29.0
* [[`fa2bf431`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/fa2bf431)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to e7e105d
* [[`64c96e75`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/64c96e75)] - **deps**: update actions&#x2F;checkout digest to 6d193bf
* [[`b0adbadf`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b0adbadf)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v1.11.1
* [[`3340e34d`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/3340e34d)] - **deps**: update module github.com&#x2F;sylabs&#x2F;sif&#x2F;v2 to v2.19.1
* [[`cc07f2f5`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/cc07f2f5)] - **deps**: update module github.com&#x2F;anchore&#x2F;stereoscope to v0.0.3
* [[`277107c5`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/277107c5)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 9b4947d
* [[`92e3f761`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/92e3f761)] - **deps**: update kubernetes versions to v0.31.0
* [[`7192fde9`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/7192fde9)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libk8soci digest to c1ac5a8
* [[`a7c0c72f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/a7c0c72f)] - **deps**: update actions&#x2F;checkout digest to 9a9194f (#684)
* [[`dc5fb12f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/dc5fb12f)] - **deps**: update module golang.org&#x2F;x&#x2F;net to v0.28.0
* [[`5f00477a`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/5f00477a)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v1.11.0
* [[`5cf9d3b0`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/5cf9d3b0)] - **deps**: update sigstore&#x2F;cosign-installer digest to 4959ce0
* [[`f36fc263`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/f36fc263)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 0cdaa3a
* [[`6179ced8`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/6179ced8)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v1.10.0
* [[`77fa2589`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/77fa2589)] - **deps**: update github.com&#x2F;anchore&#x2F;stereoscope digest to 50ce3be
* [[`386759d6`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/386759d6)] - **deps**: update alpine:3.20 docker digest to 0a4eaa0
* [[`12f5f281`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/12f5f281)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 8a7402a
* [[`1871986b`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/1871986b)] - **deps**: update module github.com&#x2F;google&#x2F;go-containerregistry to v0.20.1
* [[`1c268370`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/1c268370)] - **deps**: update kubernetes versions to v0.30.3
* [[`68937e04`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/68937e04)] - **deps**: update sigstore&#x2F;cosign-installer digest to cc23fe1
* [[`47fefcc5`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/47fefcc5)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libstandard digest to bb20d4a
* [[`44c225f0`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/44c225f0)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libk8soci digest to 9c33a39

### Common changes

* [[`8cedfc56`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/8cedfc56)] - **chore**: Update README.md (#705)


## Version 0.36.0 (2024-07-14)

### Cleanup and refactoring

* [[`f26983bf`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/f26983bf)] - **cleanup**: tidy

### Build and testing

* [[`c8abba88`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/c8abba88)] - **build**: update actions-workflow
* [[`dbf57b50`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/dbf57b50)] - **build**: update versions
* [[`f9539d9c`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/f9539d9c)] - **build**: update versions

### Documentation

* [[`a593d813`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/a593d813)] - **doc**: fix flag name (#666)

### Dependency updates

* [[`56d1958c`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/56d1958c)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libstandard digest to a569427
* [[`2eb3f68f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/2eb3f68f)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libk8soci digest to 0530113
* [[`fe291eb6`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/fe291eb6)] - **deps**: update github.com&#x2F;anchore&#x2F;stereoscope digest to 487b11e (#667)
* [[`c3744d79`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/c3744d79)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libk8soci digest to 7490a0d (#668)
* [[`9912aa28`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/9912aa28)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libstandard digest to b630d65 (#669)
* [[`19a95f09`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/19a95f09)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 46b0784 (#670)
* [[`3179e595`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/3179e595)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v1.9.0 (#671)
* [[`902a780b`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/902a780b)] - **deps**: update module github.com&#x2F;google&#x2F;go-containerregistry to v0.20.0 (#672)
* [[`87e852dd`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/87e852dd)] - **deps**: update module github.com&#x2F;sylabs&#x2F;sif&#x2F;v2 to v2.18.0 (#673)
* [[`bc048045`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/bc048045)] - **deps**: update github.com&#x2F;anchore&#x2F;stereoscope digest to e46739e (#663)
* [[`97e95bc8`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/97e95bc8)] - **deps**: update module github.com&#x2F;sylabs&#x2F;sif&#x2F;v2 to v2.17.1 (#662)
* [[`27b93a77`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/27b93a77)] - **deps**: update alpine:3.20 docker digest to b89d9c9 (#660)
* [[`cf775323`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/cf775323)] - **deps**: update sigstore&#x2F;cosign-installer digest to b235ed9 (#661)
* [[`d8c5c4e1`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d8c5c4e1)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v1.8.0 (#664)
* [[`5e278337`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/5e278337)] - **deps**: update module golang.org&#x2F;x&#x2F;net to v0.27.0 (#665)
* [[`5c4fcef9`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/5c4fcef9)] - **deps**: update module github.com&#x2F;google&#x2F;go-containerregistry to v0.19.2
* [[`84483396`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/84483396)] - **deps**: update kubernetes versions to v0.30.2
* [[`71b9f0bd`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/71b9f0bd)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v1.7.0
* [[`f25a91cb`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/f25a91cb)] - **deps**: update module github.com&#x2F;spf13&#x2F;cobra to v1.8.1
* [[`2525587c`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/2525587c)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 7f521ea
* [[`d22d2dbc`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d22d2dbc)] - **deps**: update actions&#x2F;checkout digest to 692973e
* [[`88cc6eec`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/88cc6eec)] - **deps**: update module golang.org&#x2F;x&#x2F;net to v0.26.0
* [[`4e0d8d9b`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4e0d8d9b)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to fc45aab


## Version 0.35.0 (2024-06-01)

### Bug fixes

* [[`1aa9c4b9`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/1aa9c4b9)] - **fix**: don&#39;t map the image name in sbom reports (#647)

### Dependency updates

* [[`04e5896c`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/04e5896c)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libk8soci digest to 0e7bdd4 (#650)
* [[`aaf78a5d`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/aaf78a5d)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v1.5.0 (#649)
* [[`05fefed3`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/05fefed3)] - **deps**: update module github.com&#x2F;emicklei&#x2F;go-restful&#x2F;v3 to v3.12.1
* [[`77e2e9be`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/77e2e9be)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to fd00a4e
* [[`dc191d84`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/dc191d84)] - **deps**: update alpine docker tag to v3.20
* [[`d1c90fc7`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d1c90fc7)] - **deps**: update sigstore&#x2F;cosign-installer digest to b49ef6b
* [[`31783ca8`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/31783ca8)] - **deps**: update actions&#x2F;checkout digest to b80ff79
* [[`1e7a2262`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/1e7a2262)] - **deps**: update actions&#x2F;checkout digest to a5ac7e5 (#638)
* [[`de9cf446`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/de9cf446)] - **deps**: update kubernetes versions to v0.30.1
* [[`e1255fdd`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/e1255fdd)] - **deps**: update sigstore&#x2F;cosign-installer digest to 7a59e5a


## Version 0.34.0 (2024-05-11)

### Dependency updates

* [[`86730764`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/86730764)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v1.4.1 (#636)
* [[`99f67bca`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/99f67bca)] - **deps**: update module golang.org&#x2F;x&#x2F;net to v0.25.0 (#637)
* [[`7669800f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/7669800f)] - **deps**: update module golang.org&#x2F;x&#x2F;exp to v0.0.0-20240506185415-9bf2ced13842
* [[`b4bac56a`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b4bac56a)] - **deps**: update sigstore&#x2F;cosign-installer digest to 8d927bd


## Version 0.33.0 (2024-05-09)

### Build and testing

* [[`645c4b21`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/645c4b21)] - **build**: replace deprecated syntax
* [[`cabd224f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/cabd224f)] - **build**: update actions-toolkit
* [[`49749ee3`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/49749ee3)] - **build**: update actions-toolkit
* [[`f185d1ab`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/f185d1ab)] - **build**: update actions-toolkit

### Documentation

* [[`e30422d8`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/e30422d8)] - **doc**: updated versions

### Dependency updates

* [[`9f47d3d3`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/9f47d3d3)] - **deps**: update module github.com&#x2F;ckotzbauer&#x2F;libk8soci to v0.0.0-20240504122132-f3ca271bd874
* [[`044757fb`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/044757fb)] - **deps**: update module github.com&#x2F;ckotzbauer&#x2F;libk8soci to v0.0.0-20240501040125-a584729085c3 (#631)
* [[`9fde1f33`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/9fde1f33)] - **deps**: update github.com&#x2F;anchore&#x2F;stereoscope digest to 2e98946 (#628)
* [[`770a9fd2`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/770a9fd2)] - **deps**: update module github.com&#x2F;ckotzbauer&#x2F;libstandard to v0.0.0-20240501040150-01588ea4e1cc (#632)
* [[`7e76e6e8`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/7e76e6e8)] - **deps**: update sigstore&#x2F;cosign-installer digest to 8c9caa0
* [[`5a49596b`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/5a49596b)] - **deps**: update actions&#x2F;checkout digest to 44c2b7a
* [[`f79711b1`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/f79711b1)] - **deps**: update sigstore&#x2F;cosign-installer digest to 19351d0 (#624)
* [[`849c66ca`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/849c66ca)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v1.3.0
* [[`d2dc3fb5`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d2dc3fb5)] - **deps**: update ckotzbauer&#x2F;actions-toolkit action to v0.44.0
* [[`09ae4d5c`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/09ae4d5c)] - **deps**: update module github.com&#x2F;anchore&#x2F;stereoscope to v0.0.2
* [[`bdebd182`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/bdebd182)] - **deps**: update actions&#x2F;checkout digest to 8459bc0
* [[`f28feb02`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/f28feb02)] - **deps**: update ckotzbauer&#x2F;actions-toolkit action to v0.43.0
* [[`bed752e6`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/bed752e6)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to fe59bbe (#619)
* [[`d3dce1fe`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d3dce1fe)] - **deps**: update module github.com&#x2F;docker&#x2F;docker to v26.0.2+incompatible [security] (#621)
* [[`71b898af`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/71b898af)] - **deps**: update actions&#x2F;checkout digest to 1d96c77 (#618)
* [[`41cd4f03`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/41cd4f03)] - **deps**: update kubernetes versions to v0.30.0 (#620)
* [[`52f0b8b3`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/52f0b8b3)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v1.2.0 (#617)
* [[`857fc5ba`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/857fc5ba)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 93d18d7 (#614)
* [[`64a2c2b5`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/64a2c2b5)] - **deps**: update sigstore&#x2F;cosign-installer digest to 59acb62 (#615)
* [[`b8800137`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b8800137)] - **deps**: update ckotzbauer&#x2F;actions-toolkit action to v0.42.1 (#616)
* [[`0324cf97`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/0324cf97)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libstandard digest to 18b1ef5
* [[`90a335e9`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/90a335e9)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libk8soci digest to 08c9609
* [[`5c3c0683`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/5c3c0683)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libk8soci digest to 92bb5de (#609)
* [[`60da0bab`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/60da0bab)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libstandard digest to 1620391 (#608)
* [[`95d378de`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/95d378de)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to c0f41cb (#604)
* [[`6d8dc57c`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/6d8dc57c)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v1.1.1 (#606)
* [[`25a055f5`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/25a055f5)] - **deps**: update module golang.org&#x2F;x&#x2F;net to v0.24.0
* [[`73ae6f52`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/73ae6f52)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libstandard digest to 5c9a967
* [[`5b1c8fb9`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/5b1c8fb9)] - **deps**: update dependency go to v1.22.2
* [[`8db68839`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/8db68839)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libk8soci digest to 21d21fe


## Version 0.32.0 (2024-04-05)

### Bug fixes

* [[`cbfae8c6`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/cbfae8c6)] - **fix**: adjust net-replace
* [[`9002ba45`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/9002ba45)] - **fix**: update golang.org&#x2F;x&#x2F;net
* [[`521bf3cf`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/521bf3cf)] - **fix**: update containerd

### Dependency updates

* [[`9d6a4691`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/9d6a4691)] - **deps**: update ckotzbauer&#x2F;actions-toolkit action to v0.40.0
* [[`968c3ecf`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/968c3ecf)] - **deps**: update codenotary&#x2F;vcn docker tag to v1.1.1
* [[`f96c6e47`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/f96c6e47)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to a685a6e

### Common changes

* [[`a715b4f2`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/a715b4f2)] - **chore**: Add new flags to toggle deletion of orphan images, setting parent project and dtrack project name by k8s pod annotation (#563)


## Version 0.31.0 (2024-03-29)

### Build and testing

* [[`333091f6`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/333091f6)] - **build**: update pipelines

### Documentation

* [[`dd701f1b`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/dd701f1b)] - **doc**: update doc

### Dependency updates

* [[`ce13e652`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ce13e652)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v1.1.0 (#567)
* [[`5c78bd16`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/5c78bd16)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to a85f2c6 (#591)
* [[`b124eac3`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b124eac3)] - **deps**: update sigstore&#x2F;cosign-installer digest to 162dfdf (#596)
* [[`cb22274f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/cb22274f)] - **deps**: update module github.com&#x2F;docker&#x2F;docker to v24.0.9+incompatible [security] (#598)
* [[`7d6375f9`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/7d6375f9)] - **deps**: update module github.com&#x2F;sylabs&#x2F;sif&#x2F;v2 to v2.16.0 (#597)
* [[`76cd4272`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/76cd4272)] - **deps**: update module github.com&#x2F;emicklei&#x2F;go-restful&#x2F;v3 to v3.12.0
* [[`c57852c2`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/c57852c2)] - **deps**: update dependency go to v1.22.1
* [[`fb972368`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/fb972368)] - **deps**: update kubernetes versions to v0.29.3
* [[`8220ea84`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/8220ea84)] - **deps**: update actions&#x2F;checkout digest to cd7d8d6
* [[`a40119e7`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/a40119e7)] - **deps**: update module google.golang.org&#x2F;protobuf to v1.33.0 [security]
* [[`35efd8c0`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/35efd8c0)] - **deps**: update module golang.org&#x2F;x&#x2F;net to v0.22.0
* [[`0eeb0c97`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/0eeb0c97)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 814bf88
* [[`6fbff4f5`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/6fbff4f5)] - **deps**: update module github.com&#x2F;sylabs&#x2F;sif&#x2F;v2 to v2.15.2
* [[`7102a0ee`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/7102a0ee)] - **deps**: update actions&#x2F;checkout digest to 8eb1f6a
* [[`9961214a`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/9961214a)] - **deps**: update module github.com&#x2F;emicklei&#x2F;go-restful&#x2F;v3 to v3.11.3
* [[`ffa859f6`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ffa859f6)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libstandard digest to 212a58c
* [[`2be1f77e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/2be1f77e)] - **deps**: update kubernetes versions to v0.29.2
* [[`d4c20565`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d4c20565)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libk8soci digest to e65c4c2
* [[`57be4d17`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/57be4d17)] - **deps**: update ckotzbauer&#x2F;actions-toolkit action to v0.38.0 (#577)
* [[`152ad665`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/152ad665)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libstandard digest to 6a3e850 (#576)
* [[`ab9c922b`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ab9c922b)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libk8soci digest to 8e91241
* [[`b9fc2791`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b9fc2791)] - **deps**: update module github.com&#x2F;opencontainers&#x2F;runc to v1.1.12 [security] (#574)
* [[`41f12f31`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/41f12f31)] - **deps**: update sigstore&#x2F;cosign-installer digest to e1523de (#571)
* [[`e9be46f6`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/e9be46f6)] - **deps**: update module github.com&#x2F;anchore&#x2F;stereoscope to v0.0.1 (#572)
* [[`60f63eb9`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/60f63eb9)] - **deps**: update module github.com&#x2F;google&#x2F;go-containerregistry to v0.19.0 (#573)
* [[`c09683e9`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/c09683e9)] - **deps**: update alpine:3.19 docker digest to c5b1261
* [[`b969e50c`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b969e50c)] - **deps**: update module github.com&#x2F;google&#x2F;uuid to v1.6.0
* [[`403368f1`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/403368f1)] - **deps**: update module github.com&#x2F;emicklei&#x2F;go-restful&#x2F;v3 to v3.11.2 (#561)
* [[`ade6322c`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ade6322c)] - **deps**: update module github.com&#x2F;google&#x2F;go-containerregistry to v0.18.0 (#568)
* [[`ba4155f0`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ba4155f0)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 1b97071 (#565)
* [[`0b393f65`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/0b393f65)] - **deps**: update github.com&#x2F;anchore&#x2F;stereoscope digest to eb656fc
* [[`309902b5`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/309902b5)] - **deps**: update kubernetes versions to v0.29.1 (#566)
* [[`4c58e11d`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4c58e11d)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to db7319d (#559)
* [[`c176d5b9`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/c176d5b9)] - **deps**: update module golang.org&#x2F;x&#x2F;net to v0.20.0
* [[`47394b46`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/47394b46)] - **deps**: update dependency go to v1.21.6
* [[`404398bd`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/404398bd)] - **deps**: update module github.com&#x2F;cloudflare&#x2F;circl to v1.3.7 [security] (#558)
* [[`18ba6e4b`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/18ba6e4b)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.100.0
* [[`42edcbea`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/42edcbea)] - **deps**: update module github.com&#x2F;emicklei&#x2F;go-restful&#x2F;v3 to v3.11.1
* [[`e7b56926`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/e7b56926)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libstandard digest to f46a1d1
* [[`da61c369`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/da61c369)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to be819d1
* [[`aa97425e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/aa97425e)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libk8soci digest to ce1086f
* [[`73a23bef`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/73a23bef)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 02704c9
* [[`ce57b5ef`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ce57b5ef)] - **deps**: update module github.com&#x2F;containerd&#x2F;containerd to v1.7.11 [security] (#550)
* [[`6e8014ef`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/6e8014ef)] - **deps**: update github.com&#x2F;anchore&#x2F;stereoscope digest to 590920d (#545)
* [[`8e393398`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/8e393398)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to dc181d7 (#546)
* [[`38cfad7b`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/38cfad7b)] - **deps**: update sigstore&#x2F;cosign-installer digest to b18d21a (#547)
* [[`9603e24c`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/9603e24c)] - **deps**: update module github.com&#x2F;sylabs&#x2F;sif&#x2F;v2 to v2.15.1 (#548)
* [[`b0352a59`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b0352a59)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.99.0 (#549)
* [[`cc5e8da6`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/cc5e8da6)] - **deps**: update kubernetes versions to v0.29.0
* [[`eab8cab4`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/eab8cab4)] - **deps**: update github.com&#x2F;anchore&#x2F;stereoscope digest to 4b999b7 (#539)
* [[`b633e522`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b633e522)] - **deps**: update module github.com&#x2F;google&#x2F;uuid to v1.5.0 (#544)
* [[`d59b7e7a`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d59b7e7a)] - **deps**: update module github.com&#x2F;dependencytrack&#x2F;client-go to v0.13.0
* [[`5832e7de`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/5832e7de)] - **deps**: update sigstore&#x2F;cosign-installer digest to 9614fae
* [[`16f46f04`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/16f46f04)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to aacd6d4


## Version 0.30.0 (2023-12-12)

### Bug fixes

* [[`03da20a1`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/03da20a1)] - **fix**: lint fixes
* [[`ec1d81b2`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ec1d81b2)] - **fix**: clear tmp contents close: #503

### Build and testing

* [[`64dce848`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/64dce848)] - **build**: add goarch

### Dependency updates

* [[`10c5a667`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/10c5a667)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to f3f8817 (#536)
* [[`801c4776`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/801c4776)] - **deps**: update alpine docker tag to v3.19
* [[`c0dd8b18`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/c0dd8b18)] - **deps**: update dependency go to v1.21.5
* [[`42d14b07`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/42d14b07)] - **deps**: update ckotzbauer&#x2F;actions-toolkit action to v0.37.2 (#535)
* [[`06b471c0`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/06b471c0)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libk8soci digest to 07f85de
* [[`0aeed040`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/0aeed040)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.98.0 (#531)
* [[`ef2d446f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ef2d446f)] - **deps**: update module github.com&#x2F;google&#x2F;go-containerregistry to v0.17.0 (#532)
* [[`a344b8f7`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/a344b8f7)] - **deps**: update module golang.org&#x2F;x&#x2F;net to v0.19.0 (#533)
* [[`335f27d0`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/335f27d0)] - **deps**: update codenotary&#x2F;vcn docker tag to v1.1.0
* [[`54aad286`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/54aad286)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 6522937
* [[`742655cd`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/742655cd)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libstandard digest to 640c25c
* [[`e79c4a11`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/e79c4a11)] - **deps**: update alpine:3.18 docker digest to 34871e7
* [[`b46d6154`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b46d6154)] - **deps**: update kubernetes versions to v0.28.4 (#523)
* [[`483600c8`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/483600c8)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.97.1
* [[`7aba0109`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/7aba0109)] - **deps**: update github.com&#x2F;anchore&#x2F;stereoscope digest to 3610f4e
* [[`e45f4b73`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/e45f4b73)] - **deps**: update module golang.org&#x2F;x&#x2F;net to v0.18.0
* [[`19e77380`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/19e77380)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.96.0
* [[`c49087c4`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/c49087c4)] - **deps**: update ckotzbauer&#x2F;actions-toolkit action to v0.37.0
* [[`09054d3c`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/09054d3c)] - **deps**: update dependency go to v1.21.4
* [[`98be58db`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/98be58db)] - **deps**: update sigstore&#x2F;cosign-installer digest to 1fc5bd3
* [[`75a49534`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/75a49534)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 9a3e603


## Version 0.29.0 (2023-11-09)

### Features and improvements

* [[`a8b97684`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/a8b97684)] - **feat**: update golang
* [[`9229f1be`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/9229f1be)] - **feat**: update syft

### Dependency updates

* [[`ec7ec9d8`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ec7ec9d8)] - **deps**: update module github.com&#x2F;spf13&#x2F;cobra to v1.8.0
* [[`a78b7c76`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/a78b7c76)] - **deps**: update module github.com&#x2F;docker&#x2F;docker to v24.0.7+incompatible [security] (#514)
* [[`b5ee7069`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b5ee7069)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libstandard digest to 363c909 (#512)
* [[`985e0265`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/985e0265)] - **deps**: update sigstore&#x2F;cosign-installer digest to 4b014e3 (#513)
* [[`055b5eb8`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/055b5eb8)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libk8soci digest to b432e7a (#511)
* [[`469b4a9d`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/469b4a9d)] - **deps**: update codenotary&#x2F;vcn docker tag to v1.0.9 (#509)
* [[`1d61d1c7`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/1d61d1c7)] - **deps**: update sigstore&#x2F;cosign-installer digest to 38ab09d (#508)
* [[`85e98a08`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/85e98a08)] - **deps**: update module github.com&#x2F;google&#x2F;uuid to v1.4.0 (#510)
* [[`ea688230`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ea688230)] - **deps**: update github.com&#x2F;anchore&#x2F;stereoscope digest to 5909e35
* [[`a758d9c3`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/a758d9c3)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.94.0
* [[`3c867288`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/3c867288)] - **deps**: update kubernetes versions to v0.28.3
* [[`ccebc4ed`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ccebc4ed)] - **deps**: update actions&#x2F;checkout digest to b4ffde6
* [[`045e0acc`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/045e0acc)] - **deps**: update module golang.org&#x2F;x&#x2F;net to v0.17.0 [security] (#500)
* [[`74b85d4d`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/74b85d4d)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.93.0
* [[`b5b6f90a`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b5b6f90a)] - **deps**: update actions&#x2F;checkout digest to 8530928
* [[`d9e2e83e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d9e2e83e)] - **deps**: update module golang.org&#x2F;x&#x2F;net to v0.17.0 [security]
* [[`51503ebb`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/51503ebb)] - **deps**: update module golang.org&#x2F;x&#x2F;net to v0.16.0 (#498)
* [[`856b75ee`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/856b75ee)] - **deps**: update module github.com&#x2F;sylabs&#x2F;sif&#x2F;v2 to v2.15.0
* [[`18c4255f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/18c4255f)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 7918f67
* [[`59f2508b`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/59f2508b)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libk8soci digest to 9d2e687
* [[`d927f620`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d927f620)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.92.0
* [[`cd4958c3`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/cd4958c3)] - **deps**: update sigstore&#x2F;cosign-installer digest to 9c520b9
* [[`097dbd46`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/097dbd46)] - **deps**: update github.com&#x2F;anchore&#x2F;stereoscope digest to bf05af5
* [[`7fa93c62`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/7fa93c62)] - **deps**: update alpine:3.18 docker digest to eece025


## Version 0.28.0 (2023-09-23)

### Bug fixes

* [[`87f4de04`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/87f4de04)] - **fix**: add retry to kubernetes.UpdatePodAnnotation (#442)

### Cleanup and refactoring

* [[`132ce440`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/132ce440)] - **cleanup**: drop support for Codenotary CAS

### Dependency updates

* [[`ba957e77`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ba957e77)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.89.0 (#474)
* [[`5bd701d5`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/5bd701d5)] - **deps**: update module github.com&#x2F;sylabs&#x2F;sif&#x2F;v2 to v2.14.1 (#490)
* [[`3369bed5`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/3369bed5)] - **deps**: update codenotary&#x2F;vcn docker tag to v1.0.8
* [[`1e204911`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/1e204911)] - **deps**: update github.com&#x2F;anchore&#x2F;stereoscope digest to 5841b53
* [[`21de2bf6`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/21de2bf6)] - **deps**: update actions&#x2F;checkout digest to 8ade135
* [[`036213a5`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/036213a5)] - **deps**: update kubernetes versions to v0.28.2
* [[`9d0bf6d2`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/9d0bf6d2)] - **deps**: update codenotary&#x2F;vcn docker tag to v1.0.6
* [[`cd66ce14`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/cd66ce14)] - **deps**: update sigstore&#x2F;cosign-installer digest to ef6a6b3
* [[`7785cea9`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/7785cea9)] - **deps**: update github.com&#x2F;anchore&#x2F;stereoscope digest to 2fc2d6c
* [[`9e0c769f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/9e0c769f)] - **deps**: update module golang.org&#x2F;x&#x2F;net to v0.15.0 (#480)
* [[`edef97c1`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/edef97c1)] - **deps**: update docker docker tag to v24.0.6
* [[`369a6de5`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/369a6de5)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 9212866
* [[`183ff69c`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/183ff69c)] - **deps**: update github.com&#x2F;anchore&#x2F;stereoscope digest to 057dda3
* [[`ace50b34`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ace50b34)] - **deps**: update actions&#x2F;checkout digest to 72f2cec
* [[`083cd98a`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/083cd98a)] - **deps**: update module github.com&#x2F;dependencytrack&#x2F;client-go to v0.12.0
* [[`7309f6a6`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/7309f6a6)] - **deps**: update sigstore&#x2F;cosign-installer digest to 11086d2
* [[`c9081fab`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/c9081fab)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libk8soci digest to 0dccca8
* [[`4bb035e1`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4bb035e1)] - **deps**: update github.com&#x2F;anchore&#x2F;stereoscope digest to 334c222
* [[`fca53a4a`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/fca53a4a)] - **deps**: update actions&#x2F;checkout digest to 8b5e8b7
* [[`3ff4240c`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/3ff4240c)] - **deps**: update module github.com&#x2F;sylabs&#x2F;sif&#x2F;v2 to v2.13.0 (#469)
* [[`1f19a9e0`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/1f19a9e0)] - **deps**: update module github.com&#x2F;google&#x2F;uuid to v1.3.1
* [[`79a13305`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/79a13305)] - **deps**: update kubernetes versions to v0.28.1
* [[`d3310959`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d3310959)] - **deps**: update github.com&#x2F;anchore&#x2F;stereoscope digest to 9f5db43
* [[`332c0056`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/332c0056)] - **deps**: update actions&#x2F;checkout digest to f43a0e5
* [[`33c6a126`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/33c6a126)] - **deps**: update module github.com&#x2F;emicklei&#x2F;go-restful&#x2F;v3 to v3.11.0 (#464)
* [[`24dcea2c`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/24dcea2c)] - **deps**: update kubernetes versions to v0.28.0 (#462)
* [[`06a121b7`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/06a121b7)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.87.1
* [[`9912f3a4`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/9912f3a4)] - **deps**: update sigstore&#x2F;cosign-installer digest to 37f3871
* [[`13a178c2`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/13a178c2)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to d852ddb
* [[`b677e664`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b677e664)] - **deps**: update actions&#x2F;checkout digest to 7739b9b
* [[`cbad081e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/cbad081e)] - **deps**: update module github.com&#x2F;sylabs&#x2F;sif&#x2F;v2 to v2.12.0
* [[`eca3497b`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/eca3497b)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 89c5cff
* [[`521b9d6b`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/521b9d6b)] - **deps**: update alpine:3.18 docker digest to 7144f7b
* [[`d8d3f5b3`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d8d3f5b3)] - **deps**: update module golang.org&#x2F;x&#x2F;net to v0.14.0 (#455)
* [[`9406a748`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/9406a748)] - **deps**: update module github.com&#x2F;google&#x2F;go-containerregistry to v0.16.1
* [[`bacd8ef9`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/bacd8ef9)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libstandard digest to 4e35261
* [[`6af633c1`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/6af633c1)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to d63ba01
* [[`a2edf431`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/a2edf431)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libk8soci digest to 019db2a
* [[`aa656c2d`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/aa656c2d)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.85.0 (#445)
* [[`726194da`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/726194da)] - **deps**: update docker docker tag to v24.0.5
* [[`3feff76f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/3feff76f)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to b0cb94b
* [[`6c692eb3`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/6c692eb3)] - **deps**: update github.com&#x2F;anchore&#x2F;stereoscope digest to d1f3d76
* [[`d6df8e66`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d6df8e66)] - **deps**: update kubernetes versions to v0.27.4
* [[`9fb30d70`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/9fb30d70)] - **deps**: update sigstore&#x2F;cosign-installer digest to a5d81fb
* [[`75a1069c`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/75a1069c)] - **deps**: update docker docker tag to v24.0.4
* [[`79e5f112`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/79e5f112)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 613f0c0
* [[`89665cc7`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/89665cc7)] - **deps**: update ckotzbauer&#x2F;actions-toolkit action to v0.36.0 (#441)


## Version 0.27.0 (2023-07-09)

### Features and improvements

* [[`29c135ea`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/29c135ea)] - **feat**: use official dependency-track client
* [[`06c17862`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/06c17862)] - **feat**: update go-tools

### Build and testing

* [[`7fe6c956`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/7fe6c956)] - **build**: update actions-toolkit

### Dependency updates

* [[`e491299c`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/e491299c)] - **deps**: update module golang.org&#x2F;x&#x2F;net to v0.12.0
* [[`aa244d35`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/aa244d35)] - **deps**: update module github.com&#x2F;dependencytrack&#x2F;client-go to v0.11.0
* [[`1a107386`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/1a107386)] - **deps**: update docker docker tag to v24.0.3
* [[`deeb6c85`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/deeb6c85)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libk8soci digest to c279efd (#436)
* [[`54ed91e1`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/54ed91e1)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libstandard digest to 20f87d3 (#435)
* [[`8e34a60c`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/8e34a60c)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 97b1e66 (#432)
* [[`11077120`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/11077120)] - **deps**: update sigstore&#x2F;cosign-installer digest to 6e04d22 (#433)
* [[`93dba90d`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/93dba90d)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.84.1 (#434)
* [[`26dc6dd2`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/26dc6dd2)] - **deps**: update sigstore&#x2F;cosign-installer digest to d130283 (#430)
* [[`b99e9a52`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b99e9a52)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.84.0
* [[`912ba564`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/912ba564)] - **deps**: update github.com&#x2F;anchore&#x2F;stereoscope digest to 8c7173e
* [[`7516ec79`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/7516ec79)] - **deps**: update module golang.org&#x2F;x&#x2F;net to v0.11.0 (#426)
* [[`e61c4b21`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/e61c4b21)] - **deps**: update kubernetes versions to v0.27.3 (#423)
* [[`4f3e03a3`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4f3e03a3)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.83.1 (#424)
* [[`b744764f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b744764f)] - **deps**: update module github.com&#x2F;sylabs&#x2F;sif&#x2F;v2 to v2.11.5 (#425)
* [[`8c7362ee`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/8c7362ee)] - **deps**: update sigstore&#x2F;cosign-installer digest to ef0e969
* [[`2c6f994b`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/2c6f994b)] - **deps**: update alpine:3.18 docker digest to 82d1e9d
* [[`0b32b3be`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/0b32b3be)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.83.0 (#419)
* [[`0d0d86f9`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/0d0d86f9)] - **deps**: update sigstore&#x2F;cosign-installer digest to 871cdc7
* [[`b20a967b`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b20a967b)] - **deps**: update github.com&#x2F;anchore&#x2F;stereoscope digest to 5b5049b
* [[`be23baf8`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/be23baf8)] - **deps**: update actions&#x2F;checkout digest to 96f5310
* [[`2da28e81`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/2da28e81)] - **deps**: update module github.com&#x2F;sirupsen&#x2F;logrus to v1.9.3 (#413)
* [[`bbf1da5e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/bbf1da5e)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libk8soci digest to 127a0e6
* [[`7e73d0e6`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/7e73d0e6)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libstandard digest to 211d40c
* [[`6d1ee021`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/6d1ee021)] - **deps**: update sigstore&#x2F;cosign-installer digest to 1a22e17
* [[`2c2ca955`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/2c2ca955)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 2e198f4
* [[`e4f2e028`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/e4f2e028)] - **deps**: update docker docker tag to v24.0.2
* [[`00f9a9ad`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/00f9a9ad)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.82.0
* [[`850d6d67`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/850d6d67)] - **deps**: update module github.com&#x2F;stretchr&#x2F;testify to v1.8.3
* [[`738233a1`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/738233a1)] - **deps**: update docker docker tag to v24
* [[`bc5036c5`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/bc5036c5)] - **deps**: update module github.com&#x2F;sylabs&#x2F;sif&#x2F;v2 to v2.11.4
* [[`24321261`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/24321261)] - **deps**: update module github.com&#x2F;sirupsen&#x2F;logrus to v1.9.2
* [[`62e53444`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/62e53444)] - **deps**: update kubernetes versions to v0.27.2
* [[`999534e7`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/999534e7)] - **deps**: update module github.com&#x2F;google&#x2F;go-containerregistry to v0.15.2
* [[`f0758565`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/f0758565)] - **deps**: update codenotary&#x2F;vcn docker tag to v1.0.5
* [[`c931506b`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/c931506b)] - **deps**: update sigstore&#x2F;cosign-installer digest to dd6b2e2
* [[`11dbad2a`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/11dbad2a)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 03e9162
* [[`c1699b5e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/c1699b5e)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libstandard digest to a8c0d82
* [[`f51f7f3d`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/f51f7f3d)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libk8soci digest to d9352f8

### Common changes

* [[`c3ce9665`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/c3ce9665)] - **dtrack**: expose mTLS configuration (#427)


## Version 0.26.1 (2023-05-13)

### Bug fixes

* [[`ee896258`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ee896258)] - **fix**: update syft

### Security

* [[`816a9ec6`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/816a9ec6)] - **security**: update github.com&#x2F;docker&#x2F;distribution

### Dependency updates

* [[`a8815eeb`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/a8815eeb)] - **deps**: update module github.com&#x2F;cloudflare&#x2F;circl to v1.3.3 [security]
* [[`e5f2c5b2`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/e5f2c5b2)] - **deps**: update sigstore&#x2F;cosign-installer digest to 84448ba
* [[`aca57c53`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/aca57c53)] - **deps**: update docker docker tag to v23.0.6
* [[`0c91696b`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/0c91696b)] - **deps**: update alpine docker tag to v3.18
* [[`545e2529`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/545e2529)] - **deps**: update module golang.org&#x2F;x&#x2F;net to v0.10.0
* [[`b0a87eff`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b0a87eff)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to dd950f8
* [[`a13f11eb`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/a13f11eb)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.80.0
* [[`97aaa801`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/97aaa801)] - **deps**: update module github.com&#x2F;google&#x2F;go-containerregistry to v0.15.1
* [[`b73f8159`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b73f8159)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libstandard digest to 8487cf7
* [[`e4bf35e5`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/e4bf35e5)] - **deps**: update module github.com&#x2F;sylabs&#x2F;sif&#x2F;v2 to v2.11.3
* [[`49fb6fdc`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/49fb6fdc)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libk8soci digest to 9b1b0c4


## Version 0.26.0 (2023-04-29)

### Features and improvements

* [[`4043592f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4043592f)] - **feat**: updated syft to 0.79.0
* [[`b463812e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b463812e)] - **feat**: update go version

### Cleanup and refactoring

* [[`3bb83182`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/3bb83182)] - **cleanup**: tidy go.sum

### Dependency updates

* [[`d1c1cb0f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d1c1cb0f)] - **deps**: update docker docker tag to v23.0.5
* [[`5d184a28`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/5d184a28)] - **deps**: update sigstore&#x2F;cosign-installer digest to 204a51a
* [[`efd84188`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/efd84188)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 47ecfdc
* [[`0340c117`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/0340c117)] - **deps**: update docker docker tag to v23.0.4
* [[`e617c54a`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/e617c54a)] - **deps**: update sigstore&#x2F;cosign-installer digest to 66dd3f3
* [[`7e159b7e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/7e159b7e)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 133eef4
* [[`446ef26c`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/446ef26c)] - **deps**: update actions&#x2F;checkout digest to f095bcc
* [[`cd85539f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/cd85539f)] - **deps**: update kubernetes versions to v0.27.1
* [[`8c25eef9`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/8c25eef9)] - **deps**: update github.com&#x2F;anchore&#x2F;stereoscope digest to 8602f1a
* [[`670b43a4`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/670b43a4)] - **deps**: update actions&#x2F;checkout digest to 47fbe2d
* [[`aa013309`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/aa013309)] - **deps**: update module github.com&#x2F;docker&#x2F;docker to v23.0.3+incompatible [security]
* [[`ffe336e7`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ffe336e7)] - **deps**: update github.com&#x2F;anchore&#x2F;stereoscope digest to e95d60a
* [[`a0fb2b40`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/a0fb2b40)] - **deps**: update sigstore&#x2F;cosign-installer digest to 9e9de22
* [[`c88983e5`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/c88983e5)] - **deps**: update docker docker tag to v23.0.3
* [[`7bb5b767`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/7bb5b767)] - **deps**: update module github.com&#x2F;spf13&#x2F;cobra to v1.7.0
* [[`4a4b7743`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4a4b7743)] - **deps**: update module golang.org&#x2F;x&#x2F;net to v0.9.0
* [[`f5a5e28f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/f5a5e28f)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libk8soci digest to cb79f1d
* [[`e029e71f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/e029e71f)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libk8soci digest to e237187
* [[`a654b196`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/a654b196)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libstandard digest to b1d9d97
* [[`35a55601`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/35a55601)] - **deps**: update sigstore&#x2F;cosign-installer digest to 8348525
* [[`05502adb`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/05502adb)] - **deps**: update docker docker tag to v23.0.2
* [[`41e126ab`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/41e126ab)] - **deps**: update alpine:3.17 docker digest to 124c7d2
* [[`f6f108ef`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/f6f108ef)] - **deps**: update module github.com&#x2F;sylabs&#x2F;sif&#x2F;v2 to v2.11.1
* [[`c633af89`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/c633af89)] - **deps**: update sigstore&#x2F;cosign-installer digest to 00bf136
* [[`5eee5444`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/5eee5444)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 10a5072
* [[`34f71463`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/34f71463)] - **deps**: update github.com&#x2F;anchore&#x2F;stereoscope digest to d7551b7
* [[`9ef835fc`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/9ef835fc)] - **deps**: update actions&#x2F;checkout digest to 8f4b7f8
* [[`593a314f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/593a314f)] - **deps**: update kubernetes versions to v0.26.3
* [[`8c953676`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/8c953676)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.75.0
* [[`c812c421`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/c812c421)] - **deps**: update module google.golang.org&#x2F;protobuf to v1.29.1 [security]
* [[`f01df595`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/f01df595)] - **deps**: update actions&#x2F;checkout digest to 24cb908
* [[`74dec4cc`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/74dec4cc)] - **deps**: update module github.com&#x2F;google&#x2F;go-containerregistry to v0.14.0
* [[`ffd2194f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ffd2194f)] - **deps**: update ckotzbauer&#x2F;actions-toolkit action to v0.34.0
* [[`906ce129`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/906ce129)] - **deps**: update sigstore&#x2F;cosign-installer digest to ca922a5
* [[`ca7ae1a6`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ca7ae1a6)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 642cace
* [[`e2230883`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/e2230883)] - **deps**: update github.com&#x2F;anchore&#x2F;stereoscope digest to 7928713
* [[`4243cca1`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4243cca1)] - **deps**: update alpine:3.17 docker digest to ff6bdca
* [[`1e0fc782`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/1e0fc782)] - **deps**: update module github.com&#x2F;sylabs&#x2F;sif&#x2F;v2 to v2.11.0
* [[`20438d64`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/20438d64)] - **deps**: update module github.com&#x2F;emicklei&#x2F;go-restful&#x2F;v3 to v3.10.2
* [[`3b80204f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/3b80204f)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.74.1
* [[`a5d99e63`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/a5d99e63)] - **deps**: update sigstore&#x2F;cosign-installer digest to bd2d118
* [[`bd0d0045`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/bd0d0045)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 522b1b5
* [[`0a416c02`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/0a416c02)] - **deps**: update actions&#x2F;checkout digest to 27135e3


## Version 0.25.0 (2023-03-05)

### Build and testing

* [[`6724b80c`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/6724b80c)] - **build**: add cosign-flaf
* [[`d066802d`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d066802d)] - **build**: update tools
* [[`4c2d5da5`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4c2d5da5)] - **build**: update to go@1.20.1

### Documentation

* [[`6fb60dee`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/6fb60dee)] - **doc**: update release-table

### Security

* [[`733a2109`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/733a2109)] - **security**: small code-improvements

### Dependency updates

* [[`88280ea7`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/88280ea7)] - **deps**: update ckotzbauer&#x2F;actions-toolkit action to v0.33.3
* [[`2a1cbaf1`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/2a1cbaf1)] - **deps**: update module golang.org&#x2F;x&#x2F;net to v0.8.0
* [[`94a1190e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/94a1190e)] - **deps**: update ckotzbauer&#x2F;actions-toolkit action to v0.33.1
* [[`2d334767`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/2d334767)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 9ff063c
* [[`8eeb384c`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/8eeb384c)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libk8soci digest to 5a495f2
* [[`9f6eb68d`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/9f6eb68d)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 44a13b0
* [[`f3f3608b`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/f3f3608b)] - **deps**: update sigstore&#x2F;cosign-installer digest to c3667d9
* [[`9b39bb73`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/9b39bb73)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libstandard digest to 4fc1398
* [[`e8787e35`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/e8787e35)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.74.0
* [[`95765747`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/95765747)] - **deps**: update kubernetes versions to v0.26.2
* [[`79380c27`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/79380c27)] - **deps**: update module github.com&#x2F;stretchr&#x2F;testify to v1.8.2
* [[`f4c68612`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/f4c68612)] - **deps**: update codenotary&#x2F;vcn docker tag to v1.0.4
* [[`d4c8f5f0`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d4c8f5f0)] - **deps**: update ckotzbauer&#x2F;actions-toolkit action to v0.32.0
* [[`d11f4808`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d11f4808)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.73.0
* [[`db246ee7`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/db246ee7)] - **deps**: update module github.com&#x2F;sylabs&#x2F;sif&#x2F;v2 to v2.10.0
* [[`b4f80b52`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b4f80b52)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to c95f2b4
* [[`de6a4de4`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/de6a4de4)] - **deps**: update github.com&#x2F;anchore&#x2F;stereoscope digest to fab1c96
* [[`4e58e945`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4e58e945)] - **deps**: update github.com&#x2F;anchore&#x2F;stereoscope digest to 5d3c15e
* [[`2c6a232e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/2c6a232e)] - **deps**: update module github.com&#x2F;sylabs&#x2F;sif&#x2F;v2 to v2.9.2
* [[`a01aca07`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/a01aca07)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 5e25df0
* [[`e11d78bc`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/e11d78bc)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.72.0
* [[`a8b6054f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/a8b6054f)] - **deps**: update module golang.org&#x2F;x&#x2F;net to v0.7.0 [security]
* [[`2e2cdf3d`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/2e2cdf3d)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to a684f29
* [[`30661edf`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/30661edf)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 062eb4c
* [[`48c78fae`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/48c78fae)] - **deps**: update module golang.org&#x2F;x&#x2F;net to v0.6.0
* [[`4ef51a89`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4ef51a89)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.71.0
* [[`3ca4d83e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/3ca4d83e)] - **deps**: update alpine:3.17 docker digest to 69665d0
* [[`3a8d2995`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/3a8d2995)] - **deps**: update module github.com&#x2F;sylabs&#x2F;sif&#x2F;v2 to v2.9.1
* [[`6b917949`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/6b917949)] - **deps**: update docker docker tag to v23.0.1
* [[`4383aa9c`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4383aa9c)] - **deps**: update docker docker tag to v23
* [[`86b27c6e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/86b27c6e)] - **deps**: update github.com&#x2F;anchore&#x2F;stereoscope digest to c49244e
* [[`e613951f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/e613951f)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.70.0
* [[`ee924034`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ee924034)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libstandard digest to 451a1ba
* [[`a4b2342e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/a4b2342e)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 98cc5a0
* [[`122c4a71`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/122c4a71)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libk8soci digest to 665152e
* [[`2790a867`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/2790a867)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to a960b37
* [[`b7848f1a`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b7848f1a)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 31bee51
* [[`e2d784e4`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/e2d784e4)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.68.1
* [[`e1397cdf`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/e1397cdf)] - **deps**: update module github.com&#x2F;google&#x2F;go-containerregistry to v0.13.0


## Version 0.24.0 (2023-01-22)

### Features and improvements

* [[`13f17792`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/13f17792)] - **feat**: update actions-toolkit

### Bug fixes

* [[`fdb76e58`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/fdb76e58)] - **fix**: apply proxy-replacement for removal images too

### Cleanup and refactoring

* [[`5b736a8a`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/5b736a8a)] - **cleanup**: removed git-fallback-clone
* [[`2f462347`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/2f462347)] - **cleanup**: use ConvertSecrets from libk8soci

### Build and testing

* [[`06095cb6`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/06095cb6)] - **build**: use older goreleaser version
* [[`a4e9d0d4`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/a4e9d0d4)] - **build**: update to go@1.19.5
* [[`f2ae41c2`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/f2ae41c2)] - **build**: refactor oci-test
* [[`7820629d`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/7820629d)] - **build**: remove dependency
* [[`d6b70ca6`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d6b70ca6)] - **build**: use ttl.sh registry for oci-test
* [[`5ce731fb`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/5ce731fb)] - **build**: expose variables
* [[`f37f1688`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/f37f1688)] - **build**: use variable to test-block
* [[`8ae18343`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/8ae18343)] - **build**: prepare secrets
* [[`81ab4718`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/81ab4718)] - **build**: use new workflow
* [[`e8d92caa`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/e8d92caa)] - **build**: use new workflow
* [[`1809a099`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/1809a099)] - **build**: replace default-labels-workflow

### Documentation

* [[`0c0bdebf`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/0c0bdebf)] - **doc**: update version-table

### Security

* [[`6815e7b5`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/6815e7b5)] - **security**: update to golang.org&#x2F;x&#x2F;net@v0.4.0

### Dependency updates

* [[`b26a429e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b26a429e)] - **deps**: update kubernetes versions to v0.26.1
* [[`77b2ef34`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/77b2ef34)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.68.0
* [[`b652e583`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b652e583)] - **deps**: update docker docker tag to v20.10.23
* [[`cf4cc56c`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/cf4cc56c)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to a68e582
* [[`86f99d80`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/86f99d80)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.66.1
* [[`e45216e4`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/e45216e4)] - **deps**: update sigstore&#x2F;cosign-installer digest to 4079ad3
* [[`07d4c546`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/07d4c546)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to f9f960f
* [[`84ac1f81`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/84ac1f81)] - **deps**: update alpine:3.17 docker digest to f271e74
* [[`0ce3b646`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/0ce3b646)] - **deps**: update module golang.org&#x2F;x&#x2F;net to v0.5.0
* [[`e7fa1b45`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/e7fa1b45)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.65.0
* [[`d3c4abf6`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d3c4abf6)] - **deps**: update sigstore&#x2F;cosign-installer digest to 55fd288
* [[`35d3dc55`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/35d3dc55)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 8879d01
* [[`5adca85d`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/5adca85d)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libk8soci digest to 4a4637d
* [[`5c09e912`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/5c09e912)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libstandard digest to 7bb3724
* [[`5cc42e9f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/5cc42e9f)] - **deps**: update sigstore&#x2F;cosign-installer digest to 651c379
* [[`0e704b72`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/0e704b72)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 738e83a
* [[`85514865`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/85514865)] - **deps**: update actions&#x2F;checkout digest to ac59398
* [[`6cf5855e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/6cf5855e)] - **deps**: update ckotzbauer&#x2F;actions-toolkit action to v0.30.3
* [[`4b987a58`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4b987a58)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.64.0
* [[`29c43dbe`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/29c43dbe)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libstandard digest to df4733d
* [[`46ae2392`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/46ae2392)] - **deps**: update sigstore&#x2F;cosign-installer digest to df6c89e
* [[`5fe87142`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/5fe87142)] - **deps**: update ckotzbauer&#x2F;actions-toolkit action to v0.30.2
* [[`5f2645a6`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/5f2645a6)] - **deps**: updated libk8soci
* [[`51bb253e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/51bb253e)] - **deps**: update ckotzbauer&#x2F;actions-toolkit action to v0.29.0
* [[`d3e0cc56`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d3e0cc56)] - **deps**: update syft
* [[`a14e3a2b`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/a14e3a2b)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.63.0
* [[`18c47d0a`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/18c47d0a)] - **deps**: update goreleaser&#x2F;goreleaser-action action to v4
* [[`d9b9b06f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d9b9b06f)] - **deps**: update docker docker tag to v20.10.22
* [[`e0e574da`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/e0e574da)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 0915cd7
* [[`7d57ddce`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/7d57ddce)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libk8soci digest to 860d8e8
* [[`483d413e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/483d413e)] - **deps**: update actions&#x2F;checkout digest to 3ba5ee6
* [[`d3ecd2f3`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d3ecd2f3)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libstandard digest to 8434bdf
* [[`4007d8e7`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4007d8e7)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to ad323de
* [[`0345ae1f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/0345ae1f)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libk8soci digest to 7873cfe
* [[`fbcb7eb2`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/fbcb7eb2)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libstandard digest to 53bee11
* [[`3736b22d`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/3736b22d)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libk8soci digest to 73d18aa
* [[`df60eef4`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/df60eef4)] - **deps**: update ckotzbauer&#x2F;actions-toolkit action to v0.27.0
* [[`8de0eb09`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/8de0eb09)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libstandard digest to b84c49f
* [[`644b3dea`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/644b3dea)] - **deps**: update ckotzbauer&#x2F;actions-toolkit action to v0.26.0
* [[`4be71316`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4be71316)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libk8soci digest to b9bdf79

### Common changes

* [[`20fd5d8a`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/20fd5d8a)] - **chore**: Update golang.org&#x2F;x&#x2F;exp digest to 3c43f8b


## Version 0.23.0 (2022-12-10)

### Features and improvements

* [[`437dfce6`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/437dfce6)] - **feat**: add initial registry-proxy implementation

### Bug fixes

* [[`9ab17429`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/9ab17429)] - **fix**: kubernetes update
* [[`68148a32`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/68148a32)] - **fix**: clarify usge
* [[`54932bad`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/54932bad)] - **fix**: update to syft@0.62.1 to fix spdx ordering

### Cleanup and refactoring

* [[`c107f84e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/c107f84e)] - **cleanup**: deprecate git-fallback-clone

### Build and testing

* [[`1b160795`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/1b160795)] - **test**: check error
* [[`4c74f0d3`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4c74f0d3)] - **test**: deactivate spdxjson tests

### Documentation

* [[`070735d4`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/070735d4)] - **doc**: removed link
* [[`f928128d`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/f928128d)] - **doc**: added version

### Dependency updates

* [[`725ba445`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/725ba445)] - **deps**: update to go@1.19.4
* [[`40c47636`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/40c47636)] - **deps**: update kubernetes versions to v0.26.0
* [[`6dd7f358`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/6dd7f358)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libk8soci digest to 883addd
* [[`73d8c099`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/73d8c099)] - **deps**: update sigstore&#x2F;cosign-installer digest to b6757d8
* [[`ea75ea98`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ea75ea98)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 732eee0
* [[`3a4109cb`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/3a4109cb)] - **deps**: update github.com&#x2F;anchore&#x2F;stereoscope digest to c5ff155
* [[`4ed3af56`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4ed3af56)] - **deps**: update module github.com&#x2F;pjbgf&#x2F;sha1cd to v0.2.3
* [[`fb7b3b20`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/fb7b3b20)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 6dcec33
* [[`2d7d94e9`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/2d7d94e9)] - **deps**: rollback to syft@0.62.1
* [[`47092aad`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/47092aad)] - **deps**: updated libk8soci with git multi_ack support
* [[`a57737b7`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/a57737b7)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.62.3
* [[`93dec8df`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/93dec8df)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libk8soci digest to 8818bf9
* [[`a4f1e9aa`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/a4f1e9aa)] - **deps**: update github.com&#x2F;anchore&#x2F;stereoscope digest to 3b80d98
* [[`12fbd852`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/12fbd852)] - **deps**: update module github.com&#x2F;nscuro&#x2F;dtrack-client to v0.7.0
* [[`16d6fc87`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/16d6fc87)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libstandard digest to f92ba67
* [[`49816283`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/49816283)] - **deps**: update module github.com&#x2F;sylabs&#x2F;sif&#x2F;v2 to v2.9.0
* [[`fc4f7597`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/fc4f7597)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 6ab00d0
* [[`81245dd9`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/81245dd9)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libstandard digest to e04d84d
* [[`0d2bced8`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/0d2bced8)] - **deps**: update module github.com&#x2F;emicklei&#x2F;go-restful&#x2F;v3 to v3.10.1


## Version 0.22.0 (2022-11-19)

### Features and improvements

* [[`1127ac46`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/1127ac46)] - **feat**: use syft image-pull mechanism

### Bug fixes

* [[`9632e3bd`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/9632e3bd)] - **fix**: cleanup go.sum

### Cleanup and refactoring

* [[`fe30c3af`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/fe30c3af)] - **cleanup**: remove files

### Build and testing

* [[`ab95912d`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ab95912d)] - **test**: update fixtures

### Documentation

* [[`646c8349`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/646c8349)] - **doc**: updated docs

### Dependency updates

* [[`a7594000`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/a7594000)] - **deps**: updated syft to 0.62.0
* [[`9b92743f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/9b92743f)] - **deps**: update syft
* [[`c5a57827`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/c5a57827)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.59.0
* [[`f5dd2379`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/f5dd2379)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libk8soci digest to 823db52
* [[`2f5c4aa8`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/2f5c4aa8)] - **deps**: update alpine docker tag to v3.17
* [[`34e1eb8d`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/34e1eb8d)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 8509921
* [[`9347c322`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/9347c322)] - **deps**: update actions&#x2F;checkout digest to bf08527
* [[`00a27d9a`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/00a27d9a)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 129d8d6 (#227)
* [[`34683d14`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/34683d14)] - **deps**: update module github.com&#x2F;emicklei&#x2F;go-restful&#x2F;v3 to v3.10.0
* [[`2d825be1`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/2d825be1)] - **deps**: update codenotary&#x2F;vcn docker tag to v1.0.3
* [[`89e8bd8e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/89e8bd8e)] - **deps**: update module github.com&#x2F;google&#x2F;go-containerregistry to v0.12.1
* [[`2e1cf608`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/2e1cf608)] - **deps**: update kubernetes versions to v0.25.4 (#229)
* [[`811f414d`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/811f414d)] - **deps**: update actions&#x2F;checkout digest to 5c3ccc2 (#226)
* [[`c897eb6a`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/c897eb6a)] - **deps**: update ckotzbauer&#x2F;actions-toolkit action to v0.25.0


## Version 0.21.0 (2022-11-07)

### Build and testing

* [[`6c66d0f1`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/6c66d0f1)] - **build**: use new slsa-provenance

### Dependency updates

* [[`eb986d6a`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/eb986d6a)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to f965990 (#225)
* [[`8e33d7cb`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/8e33d7cb)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libstandard digest to 3b97f5c
* [[`01fce52e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/01fce52e)] - **deps**: update ckotzbauer&#x2F;actions-toolkit action to v0.24.0
* [[`b640b472`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b640b472)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to c99f073
* [[`4203ce00`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4203ce00)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libk8soci digest to 09b45d7
* [[`403a2fcc`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/403a2fcc)] - **deps**: update to go@1.19.3
* [[`ebd1232d`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ebd1232d)] - **deps**: update module github.com&#x2F;spf13&#x2F;cobra to v1.6.1 (#218)
* [[`8cda7697`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/8cda7697)] - **deps**: update module github.com&#x2F;sylabs&#x2F;sif&#x2F;v2 to v2.8.3 (#220)
* [[`7173d503`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/7173d503)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 83b7d23 (#215)
* [[`94e4dddc`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/94e4dddc)] - **deps**: update sigstore&#x2F;cosign-installer digest to 7bca8b4 (#216)
* [[`3c4202b8`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/3c4202b8)] - **deps**: update docker docker tag to v20.10.21 (#217)
* [[`3c4c5d6c`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/3c4c5d6c)] - **deps**: update module github.com&#x2F;stretchr&#x2F;testify to v1.8.1 (#219)
* [[`624ae08f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/624ae08f)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to a1e5550 (#214)
* [[`20283401`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/20283401)] - **deps**: update ckotzbauer&#x2F;actions-toolkit action to v0.23.0 (#213)
* [[`becc5f9e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/becc5f9e)] - **deps**: update module github.com&#x2F;sylabs&#x2F;sif&#x2F;v2 to v2.8.2 (#210)
* [[`06038df5`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/06038df5)] - **deps**: update actions&#x2F;checkout digest to 1f9a0c2 (#206)
* [[`7ebd8147`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/7ebd8147)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 2094472 (#207)
* [[`8ccb629c`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/8ccb629c)] - **deps**: update sigstore&#x2F;cosign-installer digest to 9becc61 (#208)
* [[`8a94f997`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/8a94f997)] - **deps**: update docker docker tag to v20.10.20 (#209)
* [[`f4cc5286`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/f4cc5286)] - **deps**: update module github.com&#x2F;google&#x2F;go-containerregistry to v0.12.0 (#212)
* [[`a78be4d5`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/a78be4d5)] - **deps**: update kubernetes versions to v0.25.3
* [[`a216ba71`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/a216ba71)] - **deps**: update module github.com&#x2F;spf13&#x2F;cobra to v1.6.0
* [[`bd5e47c8`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/bd5e47c8)] - **deps**: update docker docker tag to v20.10.19
* [[`047e06ce`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/047e06ce)] - **deps**: update sigstore&#x2F;cosign-installer digest to c6d50c2
* [[`11116919`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/11116919)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 4de253d


## Version 0.20.0 (2022-10-08)

### Bug fixes

* [[`a5452b97`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/a5452b97)] - **fix**: map pod labels (#194)
* [[`44146ade`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/44146ade)] - **fix**: fix fatal statements
* [[`2601fea3`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/2601fea3)] - **fix**: fail on target-init error

### Security

* [[`d5737bd4`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d5737bd4)] - **security**: update github.com&#x2F;sylabs&#x2F;sif&#x2F;v2

### Dependency updates

* [[`f8e5d78f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/f8e5d78f)] - **deps**: update to go@1.19.2
* [[`d0ad1c04`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d0ad1c04)] - **deps**: update codenotary&#x2F;vcn docker tag to v1.0.2
* [[`cca44dd2`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/cca44dd2)] - **deps**: update sigstore&#x2F;cosign-installer digest to 7cc35d7
* [[`664e36f7`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/664e36f7)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 316c755
* [[`b8ebd888`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b8ebd888)] - **deps**: update actions&#x2F;checkout digest to 8230315
* [[`5e28b829`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/5e28b829)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 540bb73
* [[`ce4eea51`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ce4eea51)] - **deps**: update ckotzbauer&#x2F;actions-toolkit action to v0.21.3 (#191)


## Version 0.19.0 (2022-10-01)

### Features and improvements

* [[`796b1aaf`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/796b1aaf)] - **feat**: add pod-labels to dtrack close #172

### Bug fixes

* [[`862539af`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/862539af)] - **fix**: properly maintain imageMap for dtrack
* [[`70abfcc6`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/70abfcc6)] - **fix**: Properly build dtrack imageProjectMap (#184)

### Documentation

* [[`a7399c95`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/a7399c95)] - **doc**: update docs

### Dependency updates

* [[`d1f4ab7a`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d1f4ab7a)] - **deps**: update libk8soci
* [[`8c2915c7`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/8c2915c7)] - **deps**: update to golang 1.19.1
* [[`db053212`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/db053212)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libk8soci digest to 9d8a11f (#189)
* [[`ecdb0e41`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ecdb0e41)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libstandard digest to ae09c4e (#190)
* [[`29651c98`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/29651c98)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.58.0
* [[`0ed1aba5`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/0ed1aba5)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to ec3f013
* [[`4df77d04`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4df77d04)] - **deps**: update actions&#x2F;checkout digest to e6d535c


## Version 0.18.0 (2022-09-24)

### Features and improvements

* [[`ec17ccbe`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ec17ccbe)] - **feat**: update Codenotary VCN to 1.0.1

### Cleanup and refactoring

* [[`68a2a661`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/68a2a661)] - **cleanup**: use git-implementation from libk8soci
* [[`849134b3`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/849134b3)] - **cleanup**: go-mod-tidy

### Documentation

* [[`1d2d361f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/1d2d361f)] - **doc**: updated version-table
* [[`8e65d89b`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/8e65d89b)] - **doc**: update VCN docs
* [[`e1d242cc`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/e1d242cc)] - **doc**: add git-init note

### Dependency updates

* [[`d868e046`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d868e046)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.57.0 (#170)
* [[`c8d5f103`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/c8d5f103)] - **deps**: update kubernetes versions to v0.25.2
* [[`fa3ad710`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/fa3ad710)] - **deps**: update sigstore&#x2F;cosign-installer digest to ced07f2
* [[`e24bb779`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/e24bb779)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 439092d
* [[`fb238932`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/fb238932)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libk8soci digest to cfc4b76


## Version 0.17.0 (2022-09-17)

### Features and improvements

* [[`a2dfe037`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/a2dfe037)] - **feat**: add git-fallback-mode to workaround multi_ack issue (#171)
* [[`eb12f659`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/eb12f659)] - **feat**: reworked git-auth; added github-app support close #141

### Cleanup and refactoring

* [[`68b989f1`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/68b989f1)] - **cleanup**: file removals

### Documentation

* [[`0f4635d8`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/0f4635d8)] - **doc**: updated version-table

### Dependency updates

* [[`99542d3c`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/99542d3c)] - **deps**: update kubernetes versions to v0.25.1
* [[`a0589380`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/a0589380)] - **deps**: update docker docker tag to v20.10.18
* [[`230e8349`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/230e8349)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to b168a2c
* [[`4b9256fd`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4b9256fd)] - **deps**: update ckotzbauer&#x2F;actions-toolkit action to v0.20.0
* [[`5eca1779`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/5eca1779)] - **deps**: update codenotary&#x2F;cas docker tag to v1.0.3
* [[`ee3d2108`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ee3d2108)] - **deps**: update sigstore&#x2F;cosign-installer digest to f3c664d
* [[`040d0df1`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/040d0df1)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 5c715a9
* [[`f7ad99ee`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/f7ad99ee)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libk8soci digest to 1b257a4


## Version 0.16.0 (2022-09-09)

### Features and improvements

* [[`17139c89`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/17139c89)] - **feat**: add configmap target (#163)
* [[`11ba433b`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/11ba433b)] - **feat**: add pod namespace as tag in dtrack project (#157)

### Bug fixes

* [[`02656337`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/02656337)] - **fix**: add watch-permission for pods
* [[`85b5a74a`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/85b5a74a)] - **fix**: Grant &#x60;watch&#x60; permissionson on &#x60;Pods&#x60; to ServiceAccount (#162)

### Cleanup and refactoring

* [[`a1d33324`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/a1d33324)] - **cleanup**: add target-context

### Build and testing

* [[`56e8ab4c`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/56e8ab4c)] - **build**: fix condition

### Documentation

* [[`b97e6e48`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b97e6e48)] - **doc**: update version-docs

### Dependency updates

* [[`5dddd500`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/5dddd500)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to 334a238
* [[`519652df`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/519652df)] - **deps**: update kubernetes versions to v0.25.0
* [[`90064cc8`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/90064cc8)] - **deps**: update sigstore&#x2F;cosign-installer digest to 14d4334
* [[`14865951`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/14865951)] - **deps**: update golang.org&#x2F;x&#x2F;exp digest to bd9bcdd


## Version 0.15.1 (2022-08-20)

### Bug fixes

* [[`a0346aa3`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/a0346aa3)] - **fix**: handle git-errors correctly
* [[`addc0ada`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/addc0ada)] - **fix**: initialize targets async

### Documentation

* [[`36817ad7`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/36817ad7)] - **doc**: updated changelog [skip ci]


## Version 0.15.0 (2022-08-20)

### BREAKING CHANGES

Due to the possibility of real-time processing with cache-informers, the default value of the `cron` flag was changed to an empty string.
Without explicitly defining the flag, cron scheduling is now disabled by default.
Due to the major refactoring of the code base, this update must be done carefully.

### Features and improvements

* [[`8d4d7293`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/8d4d7293)] - **feat**: Add Pod-Informer (#151)
* [[`d214f871`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d214f871)] - **feat**: use go 1.19

### Build and testing

* [[`490e9c83`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/490e9c83)] - **build**: update golangci-lint
* [[`6bba0740`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/6bba0740)] - **build**: update golangci-lint

### Documentation

* [[`4324c429`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4324c429)] - **doc**: updated docs for new release

### Security

* [[`7503e23b`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/7503e23b)] - **security**: update to go-restful@3.8.0
* [[`0c7478c8`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/0c7478c8)] - **security**: update go-restful

### Dependency updates

* [[`e6cef8a3`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/e6cef8a3)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.54.0 (#155)
* [[`8214b089`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/8214b089)] - **deps**: update kubernetes versions to v0.24.4
* [[`ad381acb`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ad381acb)] - **deps**: update sigstore&#x2F;cosign-installer digest to 716fc02
* [[`84a9e5c7`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/84a9e5c7)] - **deps**: update ckotzbauer&#x2F;actions-toolkit action to v0.19.0
* [[`c5d9856e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/c5d9856e)] - **deps**: update alpine:3.16 docker digest to bc41182
* [[`b2cec7ef`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b2cec7ef)] - **deps**: update module github.com&#x2F;emicklei&#x2F;go-restful&#x2F;v3 to v3.9.0 (#148)
* [[`79a8d53f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/79a8d53f)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.53.4 (#147)
* [[`6435dc47`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/6435dc47)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libstandard digest to e3c9900
* [[`d5cfd847`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d5cfd847)] - **deps**: update sigstore&#x2F;cosign-installer digest to 5a02ebd
* [[`40477c68`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/40477c68)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libk8soci digest to 0c88acc
* [[`4f10535b`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4f10535b)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.53.0
* [[`e023dd75`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/e023dd75)] - **deps**: update sigstore&#x2F;cosign-installer digest to 09a077b


## Version 0.14.0 (2022-07-24)

### Bug fixes

* [[`2a423903`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/2a423903)] - **fix**: don&#39;t hang forever

### Cleanup and refactoring

* [[`b0175b96`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b0175b96)] - **cleanup**: integrated libstandard

### Build and testing

* [[`1e0fd179`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/1e0fd179)] - **build**: update actions-toolkit

### Documentation

* [[`805460e7`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/805460e7)] - **doc**: update version-table
* [[`04bcf02e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/04bcf02e)] - **doc**: update version-matrix [skip ci]

### Dependency updates

* [[`fd9f1c50`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/fd9f1c50)] - **deps**: update to go 1.18.4
* [[`294aa413`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/294aa413)] - **deps**: update module github.com&#x2F;google&#x2F;go-containerregistry to v0.11.0
* [[`8eb828ec`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/8eb828ec)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.52.0
* [[`84e8614f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/84e8614f)] - **deps**: update alpine digest to 7580ece
* [[`aceb331b`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/aceb331b)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.51.0
* [[`e0623c7d`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/e0623c7d)] - **deps**: update kubernetes versions to v0.24.3
* [[`eac0c2a5`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/eac0c2a5)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.50.0
* [[`c665f870`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/c665f870)] - **deps**: update sigstore&#x2F;cosign-installer digest to 48866aa
* [[`af5df9c8`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/af5df9c8)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libk8soci digest to 83b65b4


## Version 0.13.0 (2022-06-28)

### Bug fixes

* [[`c5ace22b`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/c5ace22b)] - **fix**: update libk8soci

### Cleanup and refactoring

* [[`3764b742`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/3764b742)] - **cleanup**: moved some k8s logics to libk8soci
* [[`e87fbf11`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/e87fbf11)] - **cleanup**: moved registry package to libk8soci
* [[`1be48395`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/1be48395)] - **cleanup**: fix test path
* [[`6bbc756c`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/6bbc756c)] - **cleanup**: move targets to own packages

### Build and testing

* [[`fecc9ced`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/fecc9ced)] - **build**: add linting (#124)
* [[`b30b9170`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b30b9170)] - **build**: fix fork condition
* [[`951230b5`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/951230b5)] - **build**: update to golang 1.18.3
* [[`811824a7`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/811824a7)] - **build**: tolerate suffixes
* [[`8240e512`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/8240e512)] - **build**: update toolkit to 0.16.0
* [[`d6d2dbe0`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d6d2dbe0)] - **build**: added dependencies
* [[`88471bde`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/88471bde)] - **build**: fix command
* [[`78bf604b`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/78bf604b)] - **test**: fix conditional execution
* [[`a592ef59`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/a592ef59)] - **test**: only execute on non-forks
* [[`64b22fe2`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/64b22fe2)] - **test**: merge tests
* [[`0b0e45a4`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/0b0e45a4)] - **test**: fix test path

### Security

* [[`d22c9d2f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d22c9d2f)] - **security**: updated containerd to 1.6.6

### Dependency updates

* [[`b21910d4`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b21910d4)] - **deps**: update ckotzbauer&#x2F;actions-toolkit action to v0.17.0
* [[`88dc0e7f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/88dc0e7f)] - **deps**: update module github.com&#x2F;google&#x2F;go-containerregistry to v0.10.0
* [[`bab83b3b`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/bab83b3b)] - **deps**: update module github.com&#x2F;spf13&#x2F;cobra to v1.5.0
* [[`44272a8d`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/44272a8d)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.49.0
* [[`23cc1405`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/23cc1405)] - **deps**: update module github.com&#x2F;stretchr&#x2F;testify to v1.7.5
* [[`49c569a6`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/49c569a6)] - **deps**: update sigstore&#x2F;cosign-installer digest to 441a29e
* [[`6d614e99`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/6d614e99)] - **deps**: update module github.com&#x2F;nscuro&#x2F;dtrack-client to v0.6.0 (#123)
* [[`17bd6ce8`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/17bd6ce8)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libk8soci digest to 5d23eb2
* [[`5f26087a`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/5f26087a)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.48.1 (#121)
* [[`eafde448`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/eafde448)] - **deps**: update dependency codenotary&#x2F;vcn to v0.9.20 (#119)
* [[`fe955100`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/fe955100)] - **deps**: update github.com&#x2F;ckotzbauer&#x2F;libk8soci digest to 769e57e
* [[`b3eb7a61`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b3eb7a61)] - **deps**: update kubernetes versions to v0.24.2 (#120)
* [[`0ddf2619`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/0ddf2619)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.47.0 (#117)
* [[`5b53a5a7`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/5b53a5a7)] - **deps**: update module github.com&#x2F;stretchr&#x2F;testify to v1.7.2 (#115)
* [[`b47a870e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b47a870e)] - **deps**: update sigstore&#x2F;cosign-installer digest to 7e0881f (#112)
* [[`2683c671`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/2683c671)] - **deps**: update dependency docker to v20.10.17 (#113)
* [[`c45fb8ed`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/c45fb8ed)] - **deps**: update module github.com&#x2F;docker&#x2F;cli to v20.10.17 (#114)
* [[`55178600`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/55178600)] - **deps**: update ckotzbauer&#x2F;actions-toolkit action to v0.15.0 (#116)
* [[`3433998a`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/3433998a)] - **deps**: update dependency codenotary&#x2F;vcn to v0.9.19


## Version 0.12.0 (2022-05-29)

### Features and improvements

* [[`7b08d4c2`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/7b08d4c2)] - **feat**: add oci-target

### Build and testing

* [[`510fe7e5`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/510fe7e5)] - **build**: add syft and cosign
* [[`996854b0`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/996854b0)] - **build**: fix password
* [[`0ff08f18`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/0ff08f18)] - **build**: fix branch
* [[`eda259d1`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/eda259d1)] - **test**: add docker-login
* [[`4a530812`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4a530812)] - **test**: add vscode debug-profile
* [[`1597b4e0`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/1597b4e0)] - **test**: split coverage profiles

### Documentation

* [[`5601c365`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/5601c365)] - **doc**: add oci-docs [skip ci]

### Security

* [[`6f8361f8`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/6f8361f8)] - **security**: enforce yaml.v3

### Dependency updates

* [[`1286ab35`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/1286ab35)] - **deps**: update module github.com&#x2F;spf13&#x2F;viper to v1.12.0
* [[`8a4a4903`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/8a4a4903)] - **deps**: update dependency alpine to v3.16
* [[`5a4212ce`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/5a4212ce)] - **deps**: update module gopkg.in&#x2F;yaml.v3 to v3.0.1
* [[`b34c4ef1`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b34c4ef1)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.46.3
* [[`3c6e690b`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/3c6e690b)] - **deps**: update kubernetes versions to v0.24.1
* [[`98438361`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/98438361)] - **deps**: update sigstore&#x2F;cosign-installer digest to 3d3d32a
* [[`7cbbc382`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/7cbbc382)] - **deps**: fix syft-update
* [[`19047624`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/19047624)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.46.1
* [[`788abb15`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/788abb15)] - **deps**: update goreleaser&#x2F;goreleaser-action action to v3
* [[`aad51e7a`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/aad51e7a)] - **deps**: update module github.com&#x2F;google&#x2F;go-containerregistry to v0.9.0

### Common changes

* [[`ad7dc282`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ad7dc282)] - **chore**: Multiple pull-secrets and optional fallback-secret (#98)
* [[`1694a80f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/1694a80f)] - **chore**: force build


## Version 0.11.0 (2022-05-14)

### Cleanup and refactoring

* [[`c9e3825f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/c9e3825f)] - **cleanup**: decouple packages from config-handling

### Build and testing

* [[`0750c686`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/0750c686)] - **build**: update to go@1.18.2
* [[`9e2765e0`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/9e2765e0)] - **build**: downgrade goreleaser
* [[`d0766034`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d0766034)] - **build**: combine test-workflows
* [[`1097894d`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/1097894d)] - **build**: fix binary-path
* [[`ceee1941`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ceee1941)] - **build**: remove test-args
* [[`77f060de`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/77f060de)] - **build**: update snyk-action
* [[`522483e7`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/522483e7)] - **test**: update syft-fixtures
* [[`39d60e49`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/39d60e49)] - **test**: add configfile test
* [[`88f36a72`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/88f36a72)] - **test**: add more syft-tests
* [[`c6202709`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/c6202709)] - **test**: add codecov coverage
* [[`240360bd`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/240360bd)] - **test**: added git-target tests
* [[`49e30be0`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/49e30be0)] - **test**: fix type
* [[`2ee94dfb`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/2ee94dfb)] - **test**: refactor unit-tests

### Documentation

* [[`7709adcb`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/7709adcb)] - **doc**: add version [skip ci]

### Dependency updates

* [[`a792350e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/a792350e)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.46.0
* [[`517fbea1`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/517fbea1)] - **deps**: update module github.com&#x2F;docker&#x2F;cli to v20.10.16
* [[`13c8fe2c`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/13c8fe2c)] - **deps**: update dependency docker to v20.10.16
* [[`0346001d`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/0346001d)] - **deps**: update ckotzbauer&#x2F;actions-toolkit action to v0.14.1
* [[`c01abc04`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/c01abc04)] - **deps**: update docker&#x2F;setup-qemu-action action to v2
* [[`d233191e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d233191e)] - **deps**: update docker&#x2F;build-push-action action to v3
* [[`a2b260c7`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/a2b260c7)] - **deps**: update docker&#x2F;setup-buildx-action action to v2
* [[`b9f806c9`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b9f806c9)] - **deps**: update module github.com&#x2F;docker&#x2F;cli to v20.10.15
* [[`7038d4a1`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/7038d4a1)] - **deps**: update dependency docker to v20.10.15
* [[`4138705b`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4138705b)] - **deps**: update kubernetes versions to v0.24.0
* [[`05eccba8`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/05eccba8)] - **deps**: update ckotzbauer&#x2F;actions-toolkit action to v0.14.0
* [[`4b5e4d5c`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4b5e4d5c)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.45.1
* [[`7d54aa79`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/7d54aa79)] - **deps**: update dependency codenotary&#x2F;vcn to v0.9.16
* [[`2532f525`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/2532f525)] - **deps**: updated syft
* [[`f334f912`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/f334f912)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.45.0
* [[`f960688c`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/f960688c)] - **deps**: update ckotzbauer&#x2F;actions-toolkit action to v0.13.0
* [[`65a1fbd6`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/65a1fbd6)] - **deps**: update module github.com&#x2F;onsi&#x2F;ginkgo&#x2F;v2 to v2.1.4
* [[`50605ad9`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/50605ad9)] - **deps**: update sigstore&#x2F;cosign-installer digest to 536b37e

### Common changes

* [[`5ed32b82`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/5ed32b82)] - **chore**: go mod tidy
* [[`e6193061`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/e6193061)] - **chore**: [typo] fix typo in startup messages
* [[`809abe22`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/809abe22)] - **chore**: go mod tidy
* [[`c9e0ee78`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/c9e0ee78)] - **chore**: Added causing error
* [[`c68c429e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/c68c429e)] - **chore**: Don&#39;t continue if list namespaces failes
* [[`bbb9afdc`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/bbb9afdc)] - **chore**: release 0.10.0
* [[`30b81d96`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/30b81d96)] - **chore**: remove some example-values [skip ci]


## Version 0.10.0 (2022-04-27)

### Common changes

* [[`30b81d96`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/30b81d96)] - **chore**: remove some example-values [skip ci]


## Version 0.10.0-beta.2 (2022-04-27)

### Bug fixes

* [[`35a78e84`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/35a78e84)] - **fix**: use empty array without a secret-name


## Version 0.10.0-beta.1 (2022-04-26)

### Bug fixes

* [[`4e2dee4f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4e2dee4f)] - **fix**: try to add chmod statement


## Version 0.10.0-beta.0 (2022-04-26)

### Features and improvements

* [[`411a9472`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/411a9472)] - **feat**: add Codenotary CAS support
* [[`91ced753`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/91ced753)] - **feat**: add vcn-metadata-attributes
* [[`4017697d`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4017697d)] - **feat**: allow optional extra-args to VCN
* [[`e0acaea3`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/e0acaea3)] - **feat**: add external job-delegation for vcn

### Bug fixes

* [[`2917d79b`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/2917d79b)] - **fix**: split by regex

### Build and testing

* [[`ffc3025f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ffc3025f)] - **build**: fix artifact-path
* [[`c9284846`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/c9284846)] - **build**: add job-image-workflow

### Documentation

* [[`2cf4d68b`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/2cf4d68b)] - **doc**: add amd64 note
* [[`cb42f105`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/cb42f105)] - **doc**: improvements to job-image docs
* [[`a129503c`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/a129503c)] - **doc**: add job-docs

### Dependency updates

* [[`42a92388`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/42a92388)] - **deps**: update kubernetes versions to v0.23.6

### Common changes

* [[`a502a2eb`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/a502a2eb)] - **chore**: split deploy-manifests


## Version 0.9.0 (2022-04-16)

### Build and testing

* [[`0db018a4`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/0db018a4)] - **build**: update to go 1.18.1

### Documentation

* [[`f10035d9`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/f10035d9)] - **doc**: update version-table [skip ci]

### Dependency updates

* [[`4476caf7`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4476caf7)] - **deps**: fix syft-update
* [[`f4ff8e50`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/f4ff8e50)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.44.1
* [[`609032bd`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/609032bd)] - **deps**: update module github.com&#x2F;spf13&#x2F;viper to v1.11.0
* [[`fb99dbc9`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/fb99dbc9)] - **deps**: update ckotzbauer&#x2F;actions-toolkit action to v0.12.1
* [[`ee2fe84d`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ee2fe84d)] - **deps**: update alpine digest to 4edbd2b


## Version 0.8.0 (2022-04-08)

### Features and improvements

* [[`e7b902a6`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/e7b902a6)] - **feat**: update to go@1.18.0

### Bug fixes

* [[`0b446e1e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/0b446e1e)] - **fix**: fix parsing of image id&#39;s for container runtimes which include a prefix before the image id
* [[`f495819e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/f495819e)] - **fix**: add namespace close #56

### Build and testing

* [[`fc495e8f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/fc495e8f)] - **build**: use reusable-workflows [6]
* [[`ccff3ee5`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ccff3ee5)] - **build**: use reusable-workflows [5]
* [[`90e363d6`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/90e363d6)] - **build**: use reusable-workflows [4]
* [[`2f110068`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/2f110068)] - **build**: use reusable-workflows [3]
* [[`2acc90b8`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/2acc90b8)] - **build**: use reusable-workflows [2]
* [[`b0cba49c`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b0cba49c)] - **build**: use reusable-workflows [1]
* [[`585cf4ba`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/585cf4ba)] - **test**: update fixtures
* [[`1b46b79e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/1b46b79e)] - **test**: update syft-fixtures

### Documentation

* [[`6e44f2ee`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/6e44f2ee)] - **doc**: update version [skip ci]

### Dependency updates

* [[`1af69827`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/1af69827)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.43.0
* [[`4bc434a9`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4bc434a9)] - **deps**: update actions&#x2F;setup-node action to v3.1.0
* [[`18984bb1`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/18984bb1)] - **deps**: update ckotzbauer&#x2F;actions-toolkit action to v0.10.1
* [[`bbc680b5`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/bbc680b5)] - **deps**: update alpine digest to f22945d
* [[`3df42d43`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/3df42d43)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.42.4 (#59)
* [[`53febe7a`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/53febe7a)] - **deps**: update alpine digest to ceeae28 (#58)
* [[`4da4adf7`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4da4adf7)] - **deps**: update module github.com&#x2F;docker&#x2F;cli to v20.10.14 (#60)
* [[`c1c1ffda`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/c1c1ffda)] - **deps**: update ckotzbauer&#x2F;actions-toolkit action to v0.10.0 (#61)
* [[`2cd77243`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/2cd77243)] - **deps**: update module github.com&#x2F;onsi&#x2F;gomega to v1.19.0 (#62)
* [[`ec4fa537`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ec4fa537)] - **deps**: bump pascalgn&#x2F;automerge-action
* [[`8e229eaa`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/8e229eaa)] - **deps**: update ckotzbauer&#x2F;label-command-action action to v2
* [[`08b2d4e8`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/08b2d4e8)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.42.0
* [[`70834f7b`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/70834f7b)] - **deps**: update alpine digest to d6d0a0e (#52)
* [[`d39e8e1d`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d39e8e1d)] - **deps**: update kubernetes versions to v0.23.5 (#53)

### Common changes

* [[`2a339356`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/2a339356)] - **chore**: fix rbac for correct install
* [[`7cfcee04`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/7cfcee04)] - **chore**: remove dependabot [skip ci]
* [[`3814029f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/3814029f)] - **chore**: update community-files [skip ci]


## Version 0.7.0 (2022-03-12)

### Features and improvements

* [[`2fedd5e1`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/2fedd5e1)] - **feat**: delete unused images from Dependency Track

### Bug fixes

* [[`151dde7a`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/151dde7a)] - **fix**: rename fixtures
* [[`9fa77304`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/9fa77304)] - **fix**: issue with image cleanup

### Documentation

* [[`4863e43a`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4863e43a)] - **doc**: add new version

### Dependency updates

* [[`404a60fe`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/404a60fe)] - **deps**: update to syft@0.41.4
* [[`4b74df4f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4b74df4f)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.41.4
* [[`2a52b94a`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/2a52b94a)] - **deps**: update module github.com&#x2F;docker&#x2F;cli to v20.10.13 (#48)
* [[`280975c3`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/280975c3)] - **deps**: update ckotzbauer&#x2F;actions-toolkit action to v0.9.0 (#49)
* [[`4fdc6734`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4fdc6734)] - **deps**: update module github.com&#x2F;spf13&#x2F;cobra to v1.4.0 (#51)
* [[`209fa941`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/209fa941)] - **deps**: update lannonbr&#x2F;issue-label-manager-action action to v3.0.1 (#45)
* [[`47ee9f1d`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/47ee9f1d)] - **deps**: update ckotzbauer&#x2F;actions-toolkit action to v0.8.0 (#46)

### Common changes

* [[`9ea6b1ef`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/9ea6b1ef)] - **chore**: pin dockerimage
* [[`5f0574f4`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/5f0574f4)] - **chore**: pin golang version


## Version 0.6.0 (2022-03-05)

### Bug fixes

* [[`a18233fb`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/a18233fb)] - **fix**: fix git-pull error

### Build and testing

* [[`d37c684e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d37c684e)] - **build**: ignore several cves
* [[`785c5c72`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/785c5c72)] - **build**: use grype for cve-scan

### Documentation

* [[`fe5b3bf4`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/fe5b3bf4)] - **doc**: fix versions [skip ci]
* [[`e78a0b54`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/e78a0b54)] - **doc**: update versions [skip ci]

### Security

* [[`4f7fdeee`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4f7fdeee)] - **security**: update containerd (GHSA-crp2-qrr5-8pq7)

### Dependency updates

* [[`34849c73`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/34849c73)] - **deps**: update to syft@0.40.1
* [[`e8d2f030`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/e8d2f030)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.40.1
* [[`3e2a6554`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/3e2a6554)] - **deps**: update actions&#x2F;setup-go action to v3
* [[`889b81b2`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/889b81b2)] - **deps**: update actions&#x2F;stale action to v5
* [[`51cf1180`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/51cf1180)] - **deps**: bump azure&#x2F;setup-kubectl from 2.0 to 2.1
* [[`b5a4e8af`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b5a4e8af)] - **deps**: bump actions&#x2F;checkout from 2 to 3
* [[`0fb9645c`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/0fb9645c)] - **deps**: update ckotzbauer&#x2F;actions-toolkit action to v0.7.0 (#39)
* [[`726ade99`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/726ade99)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.39.3 (#38)
* [[`f2d51ba7`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/f2d51ba7)] - **deps**: bump actions&#x2F;setup-node from 2.5.1 to 3.0.0


## Version 0.5.0 (2022-02-19)

### Build and testing

* [[`fe403ec2`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/fe403ec2)] - **test**: also disable test-code
* [[`93802fc9`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/93802fc9)] - **test**: add mkdir
* [[`4ea3e2e6`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4ea3e2e6)] - **test**: disable ACR tests
* [[`f09877de`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/f09877de)] - **test**: updated sbom-fixtures

### Documentation

* [[`005df7da`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/005df7da)] - **doc**: updates

### Dependency updates

* [[`66798cdc`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/66798cdc)] - **deps**: update docker&#x2F;distribution
* [[`0186c68a`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/0186c68a)] - **deps**: go mod tidy
* [[`25b3df43`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/25b3df43)] - **deps**: update module github.com&#x2F;anchore&#x2F;syft to v0.38.0
* [[`6463901f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/6463901f)] - **deps**: go mod tidy
* [[`046ad445`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/046ad445)] - **deps**: update module github.com&#x2F;onsi&#x2F;ginkgo&#x2F;v2 to v2.1.3
* [[`7446b45f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/7446b45f)] - **deps**: update pascalgn&#x2F;automerge-action commit hash to 0ba0473 (#32)
* [[`f283ebe2`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/f283ebe2)] - **deps**: update pascalgn&#x2F;size-label-action commit hash to a4655c4 (#33)
* [[`73470b9b`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/73470b9b)] - **deps**: update kubernetes versions to v0.23.4 (#34)
* [[`07ae35f4`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/07ae35f4)] - **deps**: update module github.com&#x2F;nscuro&#x2F;dtrack-client to v0.5.0 (#36)
* [[`417fea63`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/417fea63)] - **deps**: update module github.com&#x2F;onsi&#x2F;ginkgo&#x2F;v2 to v2.1.2 (#31)
* [[`030155ff`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/030155ff)] - **deps**: update ckotzbauer&#x2F;actions-toolkit action to v0.6.0 (#28)
* [[`be071dd1`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/be071dd1)] - **deps**: update module github.com&#x2F;nscuro&#x2F;dtrack-client to v0.4.0 (#30)


## Version 0.4.1 (2022-02-04)

### Bug fixes

* [[`6519b666`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/6519b666)] - **fix**: change legacy-support for .dockercfg
* [[`92c41c6e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/92c41c6e)] - **fix**: add support for legacy .dockercfg close #26


## Version 0.4.0 (2022-02-01)

### Features and improvements

* [[`492e99ed`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/492e99ed)] - **feat**: add version, use project auto-creation
* [[`549443d1`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/549443d1)] - **feat**: basic implementation for Dependency Track

### Bug fixes

* [[`67ff2fe7`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/67ff2fe7)] - **fix**: ignore &quot;already up-to-date&quot;
* [[`b384003b`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b384003b)] - **fix**: avoid concurrent runs
* [[`40024547`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/40024547)] - **fix**: improve target error-handling
* [[`d3a5768a`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d3a5768a)] - **fix**: also respect dockercfg secret-type close #26
* [[`347b8430`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/347b8430)] - **fix**: add missing rbac-rules close #24

### Build and testing

* [[`e731e895`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/e731e895)] - **build**: also build on PRs

### Documentation

* [[`9d5a1bc1`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/9d5a1bc1)] - **doc**: added dtrack docs
* [[`0e36dbe4`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/0e36dbe4)] - **doc**: improve version docs

### Common changes

* [[`43c84015`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/43c84015)] - **chore**: Fix logging and remove fallback (not needed)
* [[`7fbd4c89`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/7fbd4c89)] - **chore**: Fixed typos Dependenca -&gt; Dependency
* [[`1fa44d04`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/1fa44d04)] - **chore**: Load all projects with paging
* [[`9eff773e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/9eff773e)] - **chore**: add target-labels


## Version 0.3.1 (2022-01-30)

### Bug fixes

* [[`d1b47e06`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d1b47e06)] - **fix**: remove duplicate path-join fix: #23


## Version 0.3.0 (2022-01-29)

### Features and improvements

* [[`a93d296e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/a93d296e)] - **feat**: add ignore-annotations flag ref: #18
* [[`ed59b5aa`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ed59b5aa)] - **feat**: track process with annotations
* [[`1c4e3968`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/1c4e3968)] - **feat**: add target-validation handling
* [[`23f5285e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/23f5285e)] - **feat**: some refactoring for multi-targets
* [[`d699f346`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d699f346)] - **feat**: move git package
* [[`57a69b00`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/57a69b00)] - **feat**: use syft module instead of binary

### Bug fixes

* [[`3aecc2d5`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/3aecc2d5)] - **fix**: make image-path reproducible
* [[`484cc576`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/484cc576)] - **fix**: changed if-condition
* [[`789e7446`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/789e7446)] - **fix**: small bugfixes
* [[`bb68ee18`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/bb68ee18)] - **fix**: use other source-hint
* [[`9fab42bb`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/9fab42bb)] - **fix**: small syft fix

### Cleanup and refactoring

* [[`2e0c59e9`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/2e0c59e9)] - **cleanup**: change env-prefix to SBOM
* [[`188dfd99`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/188dfd99)] - **cleanup**: finalized target-decoupling
* [[`94a7246e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/94a7246e)] - **cleanup**: refactored logic to avoid duplicate scans
* [[`41d33fae`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/41d33fae)] - **cleanup**: small refactoring
* [[`bfe062a2`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/bfe062a2)] - **cleanup**: some refactoring

### Build and testing

* [[`87beaa7e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/87beaa7e)] - **build**: also run unit-tests
* [[`35be5e6c`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/35be5e6c)] - **test**: added syft tests

### Documentation

* [[`70428c73`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/70428c73)] - **doc**: fixes
* [[`9f6c877e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/9f6c877e)] - **doc**: several doc updates
* [[`3c60ff84`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/3c60ff84)] - **doc**: some clarifications
* [[`4b5d9d37`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4b5d9d37)] - **doc**: add parameter

### Dependency updates

* [[`ed732dc9`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ed732dc9)] - **deps**: go mod tidy for ginkgo
* [[`cbb928fa`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/cbb928fa)] - **deps**: update module github.com&#x2F;onsi&#x2F;ginkgo&#x2F;v2 to v2.1.1
* [[`e6d642f3`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/e6d642f3)] - **deps**: go mod tidy for gomega
* [[`c23777a2`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/c23777a2)] - **deps**: update module github.com&#x2F;onsi&#x2F;gomega to v1.18.1
* [[`9b23b29a`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/9b23b29a)] - **deps**: update kubernetes versions to v0.23.3 (#19)
* [[`b91489ad`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b91489ad)] - **deps**: fix go.sum
* [[`383874c1`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/383874c1)] - **deps**: update module github.com&#x2F;onsi&#x2F;gomega to v1.18.0
* [[`741d0ca9`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/741d0ca9)] - **deps**: fix go.sum
* [[`2a0f035a`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/2a0f035a)] - **deps**: update module github.com&#x2F;onsi&#x2F;ginkgo&#x2F;v2 to v2.1.0
* [[`c6702897`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/c6702897)] - **deps**: update ckotzbauer&#x2F;actions-toolkit action to v0.5.0

### Common changes

* [[`a30856d5`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/a30856d5)] - **chore**: go mod tidy
* [[`4996730f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/4996730f)] - **chore**: Create FUNDING.yml


## Version 0.2.0 (2022-01-21)

### Features and improvements

* [[`5caebcc9`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/5caebcc9)] - **feat**: add configurable sbom-format

### Bug fixes

* [[`891dfc7e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/891dfc7e)] - **fix**: remove whole directory on sbom-removal close #8

### Build and testing

* [[`ffea5729`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ffea5729)] - **build**: try to fix trigger

### Documentation

* [[`f865a13e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/f865a13e)] - **doc**: add helm example values
* [[`8199174a`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/8199174a)] - **doc**: several improvements ref: #11

### Security

* [[`b67cc1d0`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/b67cc1d0)] - **security**: update opencontainers&#x2F;image-spec

### Common changes

* [[`870f195b`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/870f195b)] - **chore**: use syft version 0.36.0 on top layer
* [[`96e043cc`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/96e043cc)] - **chore**: change the way of install syft


## Version 0.1.0 (2022-01-20)

### Features and improvements

* [[`c8f9c5e8`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/c8f9c5e8)] - **feat**: rename project
* [[`6ffc128e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/6ffc128e)] - **feat**: added git-path
* [[`a5b6bf5e`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/a5b6bf5e)] - **feat**: sbom-cleanup; refactoring and fixing
* [[`a777ccac`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/a777ccac)] - **feat**: more configuration for k8s resources
* [[`295153c7`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/295153c7)] - **feat**: configuration and daemon-service

### Build and testing

* [[`32d2c2fc`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/32d2c2fc)] - **build**: try https:&#x2F;&#x2F;index.docker.io&#x2F;v1&#x2F; server
* [[`068745cb`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/068745cb)] - **build**: use env
* [[`8acf0c86`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/8acf0c86)] - **build**: try using env
* [[`e65faa7f`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/e65faa7f)] - **build**: split steps
* [[`5a75c79d`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/5a75c79d)] - **build**: fix quotes
* [[`ead24faa`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/ead24faa)] - **build**: dry-run
* [[`87d52b47`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/87d52b47)] - **build**: use another action
* [[`3e86bf09`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/3e86bf09)] - **build**: update workflow
* [[`04e560ba`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/04e560ba)] - **build**: update workflow
* [[`383ad576`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/383ad576)] - **build**: update workflow
* [[`6a65f9f7`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/6a65f9f7)] - **build**: update workflow
* [[`79a6b63a`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/79a6b63a)] - **build**: add github-workflows
* [[`14b2b912`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/14b2b912)] - **test**: use index.docker.io
* [[`d487a5af`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/d487a5af)] - **test**: split test-registries gh-action
* [[`aaeaf29a`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/aaeaf29a)] - **test**: try to fix hub-test
* [[`0eb989b9`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/0eb989b9)] - **test**: write registry-tests

### Documentation

* [[`6261a0c0`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/6261a0c0)] - **doc**: added security
* [[`509bb9ae`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/509bb9ae)] - **docs**: added documents

### Security

* [[`36dbde86`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/36dbde86)] - **security**: update golang.org&#x2F;x&#x2F;crypto

### Dependency updates

* [[`8c58dfef`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/8c58dfef)] - **deps**: updated k8s libraries
* [[`eea2d965`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/eea2d965)] - **deps**: bump azure&#x2F;setup-kubectl from 1 to 2.0

### Common changes

* [[`c9704e7a`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/c9704e7a)] - **chore**: add quotes
* [[`5ca4e439`](https://github.com/ckotzbauer&#x2F;sbom-operator/commit/5ca4e439)] - **chore**: initial commit


