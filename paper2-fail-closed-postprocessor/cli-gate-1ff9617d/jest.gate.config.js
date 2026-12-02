module.exports = {
  testEnvironment: 'node',
  transform: {
    '^.+\\.tsx?$': ['ts-jest', {
      diagnostics: false,
      tsconfig: {
        esModuleInterop: true,
        allowJs: true,
        strict: false,
        target: 'ES2017',
        module: 'commonjs',
        moduleResolution: 'node',
        baseUrl: '.',
        paths: { '@/*': ['./*'] },
      },
    }],
  },
  moduleNameMapper: { '^@/(.*)$': '<rootDir>/$1' },
}
