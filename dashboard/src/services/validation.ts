import {z} from 'zod'

// Avant la construction des schémas, éviter la sonde new Function interdite par la CSP.
z.config({jitless:true})
