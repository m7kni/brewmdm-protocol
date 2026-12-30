# Changelog

## [5.0.0](https://github.com/m7kni/brewmdm-protocol/compare/v4.6.0...v5.0.0) (2026-12-30)


### ⚠ BREAKING CHANGES

* retire obsolete browser authentication limits ([#478](https://github.com/m7kni/brewmdm-protocol/issues/478))

### Features

* **endpoint-log:** publish storage and receipt settings limits ([#472](https://github.com/m7kni/brewmdm-protocol/issues/472)) ([353e7a8](https://github.com/m7kni/brewmdm-protocol/commit/353e7a8590b1753f6c3b3986fef4f1860015e8e0))
* retire obsolete browser authentication limits ([#478](https://github.com/m7kni/brewmdm-protocol/issues/478)) ([d851715](https://github.com/m7kni/brewmdm-protocol/commit/d8517158ac8040e8ce6940874ccb26b4b8e71160))


### Bug Fixes

* **inventory:** reconcile sorted package projections in one pass ([#474](https://github.com/m7kni/brewmdm-protocol/issues/474)) ([dd0be49](https://github.com/m7kni/brewmdm-protocol/commit/dd0be49feca3c422ce506dab46d9bd9f74744686))
* **telemetry:** align codecs with the invocation count bound ([#470](https://github.com/m7kni/brewmdm-protocol/issues/470)) ([9ccc620](https://github.com/m7kni/brewmdm-protocol/commit/9ccc62084be368d7c939bbb686ce8c2e331cc0f5))

## [4.6.0](https://github.com/m7kni/brewmdm-protocol/compare/v4.5.0...v4.6.0) (2026-12-28)


### Features

* add install state to the managed Mac catalogue in schema v4 ([#453](https://github.com/m7kni/brewmdm-protocol/issues/453)) ([b70daac](https://github.com/m7kni/brewmdm-protocol/commit/b70daaca04874fb0f493227d286cbd7aff6dabf9))

## [4.5.0](https://github.com/m7kni/brewmdm-protocol/compare/v4.4.0...v4.5.0) (2026-12-28)


### Features

* add Ubuntu 24.04 security update protocol v1 ([#450](https://github.com/m7kni/brewmdm-protocol/issues/450)) ([4d56f23](https://github.com/m7kni/brewmdm-protocol/commit/4d56f233acaa0124aa5ae044938b71155c57920d))

## [4.4.0](https://github.com/m7kni/brewmdm-protocol/compare/v4.3.0...v4.4.0) (2026-12-28)


### Features

* report Ubuntu security updates in Linux device facts ([#447](https://github.com/m7kni/brewmdm-protocol/issues/447)) ([087738e](https://github.com/m7kni/brewmdm-protocol/commit/087738e51afdc6de92669c58c7682cdad8d5537e))

## [4.3.0](https://github.com/m7kni/brewmdm-protocol/compare/v4.2.1...v4.3.0) (2026-12-27)


### Features

* **protocol:** describe Linux formula locks per platform ([#441](https://github.com/m7kni/brewmdm-protocol/issues/441)) ([384f119](https://github.com/m7kni/brewmdm-protocol/commit/384f11988f07270ef20ac6654c9056a9c6facf99))

## [4.2.1](https://github.com/m7kni/brewmdm-protocol/compare/v4.2.0...v4.2.1) (2026-12-27)


### Bug Fixes

* **protocol:** align inventory and timestamp validation ([#437](https://github.com/m7kni/brewmdm-protocol/issues/437)) ([e1c8ecc](https://github.com/m7kni/brewmdm-protocol/commit/e1c8eccd23ab0ca5a951f0941fa3225fde581968))

## [4.2.0](https://github.com/m7kni/brewmdm-protocol/compare/v4.1.1...v4.2.0) (2026-12-24)


### Features

* **protocol:** add a closed Linux formula operations reader ([#409](https://github.com/m7kni/brewmdm-protocol/issues/409)) ([625e825](https://github.com/m7kni/brewmdm-protocol/commit/625e8259286c93093aed349590531bec42e55669))


### Bug Fixes

* **protocol:** require the policy terms for Linux formula operations ([#411](https://github.com/m7kni/brewmdm-protocol/issues/411)) ([b6770e0](https://github.com/m7kni/brewmdm-protocol/commit/b6770e0fa8cdc68f2a96fd2459a05027f7918c60))

## [4.1.1](https://github.com/m7kni/brewmdm-protocol/compare/v4.1.0...v4.1.1) (2026-12-24)


### Bug Fixes

* **go:** align required integers and escaped outcomes with v1 schemas ([#407](https://github.com/m7kni/brewmdm-protocol/issues/407)) ([8a44751](https://github.com/m7kni/brewmdm-protocol/commit/8a44751664563393cae13860bc4730df35183efc))

## [4.1.0](https://github.com/m7kni/brewmdm-protocol/compare/v4.0.0...v4.1.0) (2026-12-23)


### Features

* **protocol:** add a failure category for a missing bottle ([#405](https://github.com/m7kni/brewmdm-protocol/issues/405)) ([c71835d](https://github.com/m7kni/brewmdm-protocol/commit/c71835d229328ad11190fb59c6d3357ab421eaae))

## [4.0.0](https://github.com/m7kni/brewmdm-protocol/compare/v3.0.0...v4.0.0) (2026-12-23)


### ⚠ BREAKING CHANGES

* **protocol:** remove the limits and contracts of local human sign-in ([#403](https://github.com/m7kni/brewmdm-protocol/issues/403))

### Features

* **protocol:** remove the limits and contracts of local human sign-in ([#403](https://github.com/m7kni/brewmdm-protocol/issues/403)) ([a12750e](https://github.com/m7kni/brewmdm-protocol/commit/a12750e5fa56bb69de430ec598f7b2fa2740b661))

## [3.0.0](https://github.com/m7kni/brewmdm-protocol/compare/v2.0.0...v3.0.0) (2026-12-23)


### ⚠ BREAKING CHANGES

* **protocol:** allow a larger budget for sign-in starts ([#401](https://github.com/m7kni/brewmdm-protocol/issues/401))

### Features

* **protocol:** allow a larger budget for sign-in starts ([#401](https://github.com/m7kni/brewmdm-protocol/issues/401)) ([f826455](https://github.com/m7kni/brewmdm-protocol/commit/f826455890fbd51cbd3f235083c8c8177abbf3d5))

## [2.0.0](https://github.com/m7kni/brewmdm-protocol/compare/v1.7.0...v2.0.0) (2026-12-23)


### ⚠ BREAKING CHANGES

* **protocol:** accept any macOS bottle tag, and name an app's signing team ([#399](https://github.com/m7kni/brewmdm-protocol/issues/399))

### Features

* **protocol:** accept any macOS bottle tag, and name an app's signing team ([#399](https://github.com/m7kni/brewmdm-protocol/issues/399)) ([2c229e2](https://github.com/m7kni/brewmdm-protocol/commit/2c229e277424f75802a684d62b80cc93edaac518))
