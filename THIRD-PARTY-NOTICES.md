# Third-party notices

SSHExplorer uses the software below.

## WinFsp

WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos
<https://github.com/winfsp/winfsp>

WinFsp is licensed under the GPLv3 with a special exception for free/libre and open source software.
SSHExplorer links to winfsp-msil.dll and ships the unmodified, signed WinFsp installer. That is allowed by the exception because SSHExplorer is released under the Apache License 2.0, an open-source license.
WinFsp's source code is at <https://github.com/winfsp/winfsp>. Its license text is in the License.txt file in its install folder.

## Libraries built into SSHExplorer.exe

All under the MIT License, reproduced below.

| Library | Version | Copyright |
|---|---|---|
| SSH.NET | 2026.0.1 | Copyright (c) Renci 2010-2026 |
| SshNet.Agent | 2024.2.0.1 | Copyright (c) 2021 - 2024 Stefan Rinkes |
| BouncyCastle.Cryptography | 2.7.0 | Copyright (c) 2000-2026 The Legion of the Bouncy Castle Inc. |
| Microsoft.Bcl.AsyncInterfaces | 10.0.16 | Copyright (c) Microsoft Corporation and the .NET Foundation and Contributors |
| Microsoft.Bcl.Cryptography | 10.0.15 | Copyright (c) Microsoft Corporation and the .NET Foundation and Contributors |
| Microsoft.Extensions.DependencyInjection.Abstractions | 8.0.2 | Copyright (c) Microsoft Corporation and the .NET Foundation and Contributors |
| Microsoft.Extensions.Logging.Abstractions | 8.0.3 | Copyright (c) Microsoft Corporation and the .NET Foundation and Contributors |
| System.Buffers | 4.6.1 | Copyright (c) Microsoft Corporation and the .NET Foundation and Contributors |
| System.Formats.Asn1 | 10.0.15 | Copyright (c) Microsoft Corporation and the .NET Foundation and Contributors |
| System.IO.Pipelines | 10.0.16 | Copyright (c) Microsoft Corporation and the .NET Foundation and Contributors |
| System.Memory | 4.6.3 | Copyright (c) Microsoft Corporation and the .NET Foundation and Contributors |
| System.Numerics.Vectors | 4.6.1 | Copyright (c) Microsoft Corporation and the .NET Foundation and Contributors |
| System.Runtime.CompilerServices.Unsafe | 6.1.2 | Copyright (c) Microsoft Corporation and the .NET Foundation and Contributors |
| System.Text.Encodings.Web | 10.0.16 | Copyright (c) Microsoft Corporation and the .NET Foundation and Contributors |
| System.Text.Json | 10.0.16 | Copyright (c) Microsoft Corporation and the .NET Foundation and Contributors |
| System.Threading.Tasks.Extensions | 4.6.3 | Copyright (c) Microsoft Corporation and the .NET Foundation and Contributors |
| System.ValueTuple | 4.6.2 | Copyright (c) Microsoft Corporation and the .NET Foundation and Contributors |

## Used to build SSHExplorer

Also under the MIT License.

| Tool | Version | Copyright | Use |
|---|---|---|---|
| Costura.Fody | 6.0.0 | Copyright (c) Simon Cropp | Packs the libraries above into the one exe |
| Fody | 6.8.2 | Copyright (c) Simon Cropp | Runs Costura during the build |
| PolySharp | 1.15.0 | Copyright (c) 2023 Sergio Pedri | Its generated source code is compiled into SSHExplorer's own assemblies |

## MIT License

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and
associated documentation files (the "Software"), to deal in the Software without restriction, including
without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the
following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial
portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT
LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO
EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER
IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR
THE USE OR OTHER DEALINGS IN THE SOFTWARE.
