import * as security from './dep'

export function setPassword(pw: string) {
  return security.hash(pw)
}
