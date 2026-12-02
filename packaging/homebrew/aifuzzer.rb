class Aifuzzer < Formula
  desc "Coverage-guided & gray-box fuzzer for LLMs, MCP servers, and AI agents"
  homepage "https://github.com/Shura5860/aifuzzer"
  license "AGPL-3.0-only"
  head "https://github.com/Shura5860/aifuzzer.git", branch: "main"

  depends_on "protobuf" => :build
  depends_on "rust" => :build

  def install
    system "cargo", "install", *std_cargo_args(path: "crates/aifuzzer")
  end

  test do
    assert_match "aifuzzer", shell_output("#{bin}/aifuzzer --version")
  end
end
