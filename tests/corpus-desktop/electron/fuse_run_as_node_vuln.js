const { FuseV1Options } = require('@electron/fuses');

module.exports = {
  fuses: {
    [FuseV1Options.RunAsNode]: true,
  },
};
