---
title: "ECU (DME) MS40.1 Tuning on BMW E34"
url: /bmw/e34ms40
---

## Engine: `M50B20TU` **~** `MY.94`

The [Github repository](https://github.com/zarboz/BMW-XDFs) maintained by user `@zarboz` contains [TunerPro `XDF`  File Specs Definition](https://tunerpro.net) (the *ECU's* firmware dump or other EEPROM flash destinations containing the tunemap, in a specific formatted definition files, eg., `*.xdf`).

The MS40.1 DME is equipped with a 16-bit `C167CR` [microprocessor](/electronics/mcu) from Siemens (ex. _Infenion_) based on the [`C16X`](https://en.wikipedia.org/wiki/C166_family) MCU family. It was first released in 1990 and is a controller for measurement and control tasks. It uses the well-established RISC architecture, but features some microcontroller-specific extensions such as bit-addressable memory and an interrupt system optimized for low-latency. The [`C167CR`](https://en.wikipedia.org/wiki/C166_family#C167_/_ST10_family) is a further development of the original `C16X` family, and is used predominantly in automotive applications in a German automotive manufacturers. Variants exist in different bit-widths (e.g., `C167CR` vs. `C167CRL`), different memory configurations, while some variants include [CAN bus](/canfd-specifications) communication.

* [C166 MCU Datasheet](https://www.keil.com/dd/docs/datashts/infineon/c166ism.pdf) w/ _Instruction Set Manual (ISM)_

{{< callout emoji="💡" text="MS40.1 uses a 16-bit `C167CR` microprocessor from Siemens (ex. _Infenion_) based on the [`C16X`](https://en.wikipedia.org/wiki/C166_family) MCP family. The ECU stores the data in EEPROM and a _tunemap_ can be read or written via a serial interface." >}}

The data of the map is stored in an EEPROM depending on the E34 ECU variant and engine model. An old model of the E34 without VANOS uses a BOSCH DME, unlike a VANOS variant which has been replaced in later production series.

* `MS40.1` w/ _Siemens DME_ - Uses EEPROM `27F512` (Flash EEPROM, can be read/rewritten via serial interface)
* `MS40.1` w/ _BOSCH DME_ - Uses EEPROM `27C512` (Classic EEPROM, can be read/rewritten via serial interface)

The [EEPROM](/eeprom) is a non-volatile memory that stores the map data, which can be read or written using a reader/writer. The dumped data can be used to modify the map data in regards to fuel consumption, ignition timing, and other engine parameters. Typically, the `stage #1` tune is used to describe a performance chip improvement based on the tunemap that raises the _rev limits_ (for E34 tuned values are `~6500-7000 RPM`), improving the throttle response, removing speed limiter, and other engine/fuel performance improvements. Finetuning the map data can be done using a tuning software or by modifying the EEPROM directly, for example `stage #2` tune would also apply VANOS valve timing adjustments, _et al_.

Resources:

* [Discoord URL Chat](https://discord.gg/vdVsypF)
* [What is XDF File?](https://tuniverse.it/bin-definition-files/)

The BMW `M50B20` (and `M50B20TU`) engine series is equipped with the samllest straight 6-cylinder engine that was firstly introduced in 1990 and replaced the BMW's M20B20. The main difference between M50B20 and the M50B25 is in their capability, the `B20` is a 2.0-liter engine while `B25` is 2.5-liter engine motor offering more `hp` and power. In 1992, the `M50B20` engine was equipped with phase shifters, and were installed in the "Vanos" inlet valve. At the same time, the name of the engine has also been changed into `M50B20TU` with a length of connection rods of `145mm`. The newly engine update was mainly used in the BMW models for 5-series with annotated suffix `520i` (_ie. 20i index_).

**Difference: BMW `M50B20` vs `M50B20TU`**

- `M50B20` (MY. 1990 - 1992): A base modification of engine. Specifications are as follows: _compression ratio_ - `10.5`, _power_ - `150hp @ 6000 RPM`, _torque_ - `190Nm @ 4700 RPM`
- `M50B20TU` (MY. 1992 - 1996): Newly introduced engine upgrade was additionally equipped with "VANOS phase shifter" placed on the inlet valve with duration and lift specs `228/228 deg`, and `9/9 mm` respectively. Specifications are as follows: _compression ratio_ - `11`, _power_ - `150hp @ 5900 RPM`, _torque_ - `190Nm @ 4200 RPM`

* [BMW M50B20 Engine Tuning _(Mechanical)_](http://mywikimotors.com/m50b20/#Tuning)

## TunerPro - `XDF` Files

An XDF (`eXtended Definition File`) is an essential component for ECU tuning using [TunerPro](https://tunerpro.net). It tells the software (firmware) how to interpret the data inside the ECU bin/dump file, unlocking access to editable maps, turning them into final [tuned maps](https://tuniverse.it/tuned-files/), by their mapping stage.

You will need `TunerPro RT` and the [MotronicRT R6](https://cobrartp.com/en/product/motronicrt/) from CobraRTP which is an universal EEPROM memory emulator that allows you to tune the standard ECU in real time mode. You can still tune your ECU without the `MotronicRT R6` but at the cost of losing real-time emulation (ie. _live map_) using the standard TunerPro software and EEPROM binary dump.

THe `MotronicRT R6` supports all ECUs with EEPROM memory types `27c128-27c512`, as well as `Flash 28F512` (_DIP_). These vehicles are approximately manufactured between 1984 and 1997 (_OBD1_-type vehicles). Some of the supported ECUs are: Audi (_Bosch Motronic M2.3.2, Siemens 5WP4_), BMW E28/E30/E34/E36 (_Bosch DME_, Siemens MS40.0/MS40.1_), Fiat (_Coupe 16V Turbo, Punto GT_), and many others.

More can be read on [drive2.ru](https://www.drive2.ru/c/505114818240316548/) original developers post.

## WinOLS - `OLSX` Mappack Files

**WinOLS** tuning software is able to edit the binary files read out from the ECU/ECM (engine control unit) and TCU/TCM (transmission control unit). All the data and maps are saved inside a project file, *also called mappack*. **WinOLS Damos** (“data monitoring system”), on the other hand is different. Compared to *mappacks*, the *damos* are using extension `*.dam`, `*.damos`, `*.a2l` and `*.asap2`. Furthermore, **they contain full maps** *and all other data* used by the engine control unit (ECU) and transmission control unit (TCU). Sometimes they might be refered as **super mappack**.

Checkout [WinOLS 5.91 Manual _(PDF)_](https://www.evc.de/ftp/winols/WinOLS%20HelpEn.pdf) for usage instructions. Alternatively, the [WinOLS Tuning Training](https://drive.google.com/drive/folders/1Dow2o4GEt-FkWRa_XJb3D0GBAENXOPgr) is available on this Google Drive.

* [WinOLS Reseller (Bosnia-Herzegovina 🇧🇦)](https://msolutions.ba/hr/trening/)

### Other Resources

* [Labda Sensor downstrema disable/removal in the exhaust system](https://oldskulltuning.com/special-functions-lambda-removal/)
* [Rev Limiter and its functions in RPM restrictions](https://oldskulltuning.com/special-functions-rev-limiter/), implemented in two common styles
  - **Soft cut:** limiters are a type of revolution limiters that partially cut off fuel. The engine will start to cut fuel or retard the ignition timing before the set RPM until it slowly reaches it and remains there.
  - **Hard cut:** limiters completely cut fuel or spark of the engine. These limiter types activate at the pre-set RPM and bounce off of it if throttle is applied.
* [Speed Limiter (max `kmh`, *vehicle speed*, etc.)](https://oldskulltuning.com/special-functions-rev-limiter/) vehicles has these protections implemented in specific models, and it can only have a **single point** (a fixed max vehicle speed), or **multiple points** (a fixed max vehicle speed, but if the area is hightway, then a second max speed limiter, ie. `130km/h`). See also  [Toreque Limiter](https://oldskulltuning.com/torque-limiters/ docs
* [MAP Sensor Scaling](https://oldskulltuning.com/special-functions-map-calibration/) explains its usage due to how engine works. Engines are are typicaly *fuel-injected*, therefore, MAP sensor supplies a *real-time* **manifold pressure** to the **Engine Control Unit** *(ECU/ECM)*. The MAP sensor data is used to calculate *air density*, and determine the *engine’s air mass flow rate*, *which* in turn *determines the required fuel for optimum* **combustion** and **influence** of ignition timing.
* [MAF Sensor Linearization and Scaling](https://oldskulltuning.com/special-functions-maf-scaling/). - The MAF Sensor is used to determine the mass air flow entering a [*fuel-injected* engine](https://oldskulltuning.com/fuel-delivery-ecu/). It is installed between the air filter and the intake manifold of the engine. In *modern vehicles*, an *intake air temperature* (ie. `IAT`) sensor is built instead of using Mass Air Flow *(MAF)* sensor. See also [MAF based VS SPEED DENSITY based ECUs](https://oldskulltuning.com/maf-based-ecu-vs-map-based-ecu/)
* [Open Loop vs Closed Loop](https://oldskulltuning.com/open-loop-vs-closed-loop/) intro for begginer ECU tunners
* [Tuning ECU for total beginners](https://oldskulltuning.com/how-to-tune-your-vehicle/)
* [Theory of Volumetric Efficiency in ECU tuning](https://oldskulltuning.com/volumetric-efficiency-maps/))
* [Bosch ECU/DME Insights](https://oldskulltuning.com/bosch-ecu-insights/)
* [Fuel delivery to the vehicle via ECU - Overview](https://oldskulltuning.com/fuel-delivery-ecu/)
* [Detection of `ignition timing` and `knock detection` for perfect ECU timing adjustment and synchro](https://oldskulltuning.com/ignition-timing-maps-and-knock-detection/)
* [Throttle Position Sensor (TPS)](https://oldskulltuning.com/throttle-position-sensor-and-ride-by-wire/) *ride-by-wire* based Electronic Throttle Control (ETC) which differs in its implementation of wiring system and the connection to the ECU `i/o`, having better values and combination results of the throttle system
* [Boost Pressure and Boost Limiters](https://oldskulltuning.com/boost-pressure-boost-limiters/), refers to the increase in air pressure inside the intake manifold of a forced-induction engine, such as a turbocharged or supercharged engine, which is above atmospheric pressure; and its usually meassured or labeled as `psi`, `bar` or `kPa` (*kilopascal*).
* [TunerPro Youtube Playlist for Begginers](https://www.youtube.com/playlist?list=PLiVpvgq8w2uEkzzLg6AGjGBu8AUp4cEjo), and [editing a binary dump file using TunerPro](https://oldskulltuning.com/how-to-edit-a-binary-file-using-tunerpro/)
* [E34 M50 Turbocharger DIY (via `DIYAutoTune MS3X` Kit)](https://www.bimmerforums.com/forum/showthread.php?2352601-The-DIYAutoTune-MS3X-for-OBDI-M50tu-s-for-dummies-by-a-dummy)

### References

* BMW E30 [ECU](https://www.e30zone.net/e30wiki/index.php?title=ECU) and [DME](https://www.e30zone.net/e30wiki/index.php?title=DME) Wiki via [`e30zone.net`](https://www.e30zone.net/)
* Aftermarket ECU Unit via [Speediuno Standalone OSS](https://wiki.speeduino.com/en/home) project
* [Automotive Interfaces - Detailed List](https://docs.macchina.cc/product-documentation/m2-docs/detailed-reference/interfaces)
