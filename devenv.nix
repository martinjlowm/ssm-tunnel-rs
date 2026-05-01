{ pkgs, ... }:

{
  languages.rust.enable = true;
  languages.javascript = {
    enable = true;
    npm.install.enable = true;
  };

  pre-commit.hooks.cdkactions = {
    enable = true;
    name = "cdkactions synth";
    entry = "./node_modules/.bin/tsx .cdkactions.ts";
    files = "^\\.cdkactions\\.ts$";
    pass_filenames = false;
  };
}
