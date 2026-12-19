type Probe = {isPending:boolean,isError:boolean,data?:{status:string}}

// Un échec de réactualisation peut coexister avec la dernière réponse en cache.
export function availability(probe:Probe,expected:'healthy'|'ready'){
 if(probe.isPending)return 'muted'
 if(probe.isError || probe.data?.status!==expected)return 'red'
 return 'green'
}